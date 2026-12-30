package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
)

const mixGateFederationVersion = "0.5.0"

type fedCtxKey string

const ctxFederationKeyKey fedCtxKey = "federation_key"

func federationKeyFromContext(ctx context.Context) (*models.FederationKey, bool) {
	v, ok := ctx.Value(ctxFederationKeyKey).(*models.FederationKey)
	return v, ok && v != nil
}

func permissionRank(level string) int {
	switch level {
	case models.PermReadOnly:
		return 1
	case models.PermClientManagement:
		return 2
	case models.PermFullControl:
		return 3
	default:
		return 0
	}
}

func isValidPermissionLevel(level string) bool {
	return permissionRank(level) > 0
}

func fedKeyAllowsNode(k *models.FederationKey, nodeID int64) bool {
	if k == nil || nodeID <= 0 {
		return false
	}
	if len(k.AllowedNodeIDs) == 0 {
		return true
	}
	for _, allowed := range k.AllowedNodeIDs {
		if allowed == nodeID {
			return true
		}
	}
	return false
}

func (s *Server) fedKeyAllowsClient(ctx context.Context, k *models.FederationKey, client *models.Client) bool {
	if k == nil || client == nil || !fedKeyAllowsNode(k, client.NodeID) {
		return false
	}
	attached, err := s.store.ListClientInboundsByClient(ctx, client.ID)
	if err != nil {
		return false
	}
	for _, ci := range attached {
		nodeID := ci.NodeID
		if nodeID == 0 {
			inb, iErr := s.store.GetInboundByID(ctx, ci.InboundID)
			if iErr != nil || inb == nil {
				return false
			}
			nodeID = inb.NodeID
		}
		if !fedKeyAllowsNode(k, nodeID) {
			return false
		}
	}
	return true
}

func (s *Server) requireFederationKey(minPerm string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "missing federation bearer token")
			return
		}
		rawKey := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if rawKey == "" || !strings.HasPrefix(rawKey, "mgfed_") {
			writeError(w, http.StatusUnauthorized, "invalid federation key format")
			return
		}

		hash := crypto.SHA256Hex(rawKey)
		fedKey, err := s.store.GetFederationKeyByHash(r.Context(), hash)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "invalid federation key")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to verify federation key")
			return
		}
		if !fedKey.Enabled {
			writeError(w, http.StatusForbidden, "federation key is disabled")
			return
		}
		if fedKey.ExpiresAt != nil && time.Now().UTC().After(*fedKey.ExpiresAt) {
			writeError(w, http.StatusForbidden, "federation key has expired")
			return
		}
		if permissionRank(fedKey.PermissionLevel) < permissionRank(minPerm) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("federation key permission '%s' insufficient; requires '%s'", fedKey.PermissionLevel, minPerm))
			return
		}

		_ = s.store.TouchFederationKeyUsed(r.Context(), fedKey.ID)
		ctx := context.WithValue(r.Context(), ctxFederationKeyKey, fedKey)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type createFederationKeyRequest struct {
	Name            string  `json:"name"`
	PermissionLevel string  `json:"permission_level"`
	AllowedNodeIDs  []int64 `json:"allowed_node_ids"`
	ExpiresAt       string  `json:"expires_at"`
	Enabled         *bool   `json:"enabled"`
}

type updateFederationKeyRequest struct {
	Name            string  `json:"name"`
	PermissionLevel string  `json:"permission_level"`
	AllowedNodeIDs  []int64 `json:"allowed_node_ids"`
	ExpiresAt       *string `json:"expires_at"`
	Enabled         *bool   `json:"enabled"`
}

func (s *Server) handleListFederationKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListFederationKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list federation keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) handleCreateFederationKey(w http.ResponseWriter, r *http.Request) {
	var req createFederationKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid federation key payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.PermissionLevel == "" {
		req.PermissionLevel = models.PermReadOnly
	}
	if !isValidPermissionLevel(req.PermissionLevel) {
		writeError(w, http.StatusBadRequest, "invalid permission_level")
		return
	}
	var expiresAt *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil {
			writeError(w, http.StatusBadRequest, "expires_at must be RFC3339")
			return
		}
		utc := t.UTC()
		expiresAt = &utc
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	rawHex, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate federation key")
		return
	}
	rawKey := "mgfed_" + rawHex
	prefix := rawKey
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}

	k := &models.FederationKey{
		Name:            req.Name,
		KeyHash:         crypto.SHA256Hex(rawKey),
		KeyPrefix:       prefix,
		PermissionLevel: req.PermissionLevel,
		AllowedNodeIDs:  req.AllowedNodeIDs,
		Enabled:         enabled,
		ExpiresAt:       expiresAt,
	}
	id, err := s.store.CreateFederationKey(r.Context(), k)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create federation key (duplicate name?)")
		return
	}
	created, err := s.store.GetFederationKeyByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created federation key")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"key":       created,
		"raw_token": rawKey,
	})
}

func (s *Server) handleUpdateFederationKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid federation key id")
		return
	}
	existing, err := s.store.GetFederationKeyByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "federation key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load federation key")
		return
	}

	var req updateFederationKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		existing.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.PermissionLevel) != "" {
		if !isValidPermissionLevel(req.PermissionLevel) {
			writeError(w, http.StatusBadRequest, "invalid permission_level")
			return
		}
		existing.PermissionLevel = req.PermissionLevel
	}
	if req.AllowedNodeIDs != nil {
		existing.AllowedNodeIDs = req.AllowedNodeIDs
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.ExpiresAt != nil {
		trimmed := strings.TrimSpace(*req.ExpiresAt)
		if trimmed == "" {
			existing.ExpiresAt = nil
		} else {
			t, err := time.Parse(time.RFC3339, trimmed)
			if err != nil {
				writeError(w, http.StatusBadRequest, "expires_at must be RFC3339")
				return
			}
			utc := t.UTC()
			existing.ExpiresAt = &utc
		}
	}

	if err := s.store.UpdateFederationKey(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update federation key")
		return
	}
	updated, err := s.store.GetFederationKeyByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload federation key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": updated})
}

func (s *Server) handleDeleteFederationKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid federation key id")
		return
	}
	if err := s.store.DeleteFederationKey(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "federation key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete federation key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleFedStatus(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}
	inbounds, err := s.store.ListInbounds(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load inbounds")
		return
	}

	type nodeSummary struct {
		ID            int64   `json:"id"`
		Name          string  `json:"name"`
		Host          string  `json:"host"`
		NodeRole      string  `json:"node_role"`
		Status        string  `json:"status"`
		CPUUsage      float64 `json:"cpu_usage"`
		RAMUsage      float64 `json:"ram_usage"`
		ActiveClients int     `json:"active_clients"`
	}

	scopedNodes := make([]nodeSummary, 0)
	var cpuSum, ramSum float64
	onlineNodes := 0
	onlineClients := 0
	for _, n := range nodes {
		if !fedKeyAllowsNode(fedKey, n.ID) {
			continue
		}
		scopedNodes = append(scopedNodes, nodeSummary{
			ID:            n.ID,
			Name:          n.Name,
			Host:          n.Host,
			NodeRole:      n.NodeRole,
			Status:        n.Status,
			CPUUsage:      n.CPUUsage,
			RAMUsage:      n.RAMUsage,
			ActiveClients: n.ActiveClients,
		})
		if n.Status == "online" {
			cpuSum += n.CPUUsage
			ramSum += n.RAMUsage
			onlineNodes++
		}
		onlineClients += n.ActiveClients
	}

	inboundCount := 0
	for _, inb := range inbounds {
		if fedKeyAllowsNode(fedKey, inb.NodeID) {
			inboundCount++
		}
	}

	var avgCPU, avgRAM float64
	if onlineNodes > 0 {
		avgCPU = cpuSum / float64(onlineNodes)
		avgRAM = ramSum / float64(onlineNodes)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":          mixGateFederationVersion,
		"permission_level": fedKey.PermissionLevel,
		"cpu_usage":        avgCPU,
		"ram_usage":        avgRAM,
		"online_clients":   onlineClients,
		"inbound_count":    inboundCount,
		"nodes":            scopedNodes,
	})
}

func (s *Server) handleFedListInbounds(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	list, err := s.store.ListInbounds(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load inbounds")
		return
	}
	_ = s.store.PopulateInboundCoefficients(r.Context(), list)
	filtered := make([]models.Inbound, 0, len(list))
	for i := range list {
		if fedKeyAllowsNode(fedKey, list[i].NodeID) {
			redactInboundSecrets(&list[i])
			filtered = append(filtered, list[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": filtered})
}

func (s *Server) handleFedCreateInbound(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	var req inboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}
	req.Tag = strings.TrimSpace(req.Tag)
	req.Protocol = strings.TrimSpace(strings.ToLower(req.Protocol))
	if req.Tag == "" {
		writeError(w, http.StatusBadRequest, "tag is required")
		return
	}
	if req.NodeID <= 0 {
		nodes, nErr := s.store.ListNodes(r.Context())
		if nErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to load nodes")
			return
		}
		var fallbackID int64
		for _, n := range nodes {
			if n.NodeRole == models.NodeRoleMixel || !fedKeyAllowsNode(fedKey, n.ID) {
				continue
			}
			if n.Status == "online" {
				req.NodeID = n.ID
				break
			}
			if fallbackID == 0 {
				fallbackID = n.ID
			}
		}
		if req.NodeID <= 0 {
			req.NodeID = fallbackID
		}
		if req.NodeID <= 0 {
			writeError(w, http.StatusBadRequest, "no eligible target node found on federated panel")
			return
		}
	}
	if !fedKeyAllowsNode(fedKey, req.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for target node")
		return
	}
	if req.ListenPort < 1 || req.ListenPort > 65535 {
		writeError(w, http.StatusBadRequest, "listen_port must be between 1 and 65535")
		return
	}
	node, err := s.store.GetNodeByID(r.Context(), req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load target node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran tunnel relay servers cannot host VPN inbounds")
		return
	}

	engine, err := database.EngineForProtocol(req.Protocol)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	settingsJSON, err := normalizeAndValidateInboundSettings(req.Protocol, req.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	remark := ""
	if req.Remark != nil {
		remark = stripControlChars(*req.Remark)
	}
	if req.TrafficCoefficient != nil && !database.ValidTrafficCoefficient(*req.TrafficCoefficient) {
		writeError(w, http.StatusBadRequest, "traffic_coefficient must be greater than 0 and at most 10")
		return
	}
	trafficCoefficient := 1.0
	if req.TrafficCoefficient != nil {
		trafficCoefficient = *req.TrafficCoefficient
	}
	inb := &models.Inbound{
		NodeID:             req.NodeID,
		Tag:                req.Tag,
		Remark:             remark,
		Protocol:           req.Protocol,
		Engine:             engine,
		ListenPort:         req.ListenPort,
		SettingsJSON:       settingsJSON,
		TrafficCoefficient: trafficCoefficient,
		Enabled:            enabled,
	}
	id, err := s.store.CreateInbound(r.Context(), inb)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create inbound: "+err.Error())
		return
	}
	created, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), created.NodeID)
	}
	_ = s.store.PopulateInboundCoefficient(r.Context(), created)
	redactInboundSecrets(created)
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": created})
}

func (s *Server) handleFedUpdateInbound(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}
	existing, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if !fedKeyAllowsNode(fedKey, existing.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this inbound")
		return
	}
	var req inboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid inbound payload")
		return
	}
	if strings.TrimSpace(req.Tag) != "" {
		existing.Tag = strings.TrimSpace(req.Tag)
	}
	if req.Remark != nil {
		existing.Remark = stripControlChars(*req.Remark)
	}
	if strings.TrimSpace(req.Protocol) != "" {
		proto := strings.TrimSpace(strings.ToLower(req.Protocol))
		engine, engErr := database.EngineForProtocol(proto)
		if engErr != nil {
			writeError(w, http.StatusBadRequest, engErr.Error())
			return
		}
		existing.Protocol = proto
		existing.Engine = engine
	}
	if req.ListenPort >= 1 && req.ListenPort <= 65535 {
		existing.ListenPort = req.ListenPort
	}
	if len(req.SettingsJSON) > 0 {
		merged := preserveExistingInboundSecrets(existing.SettingsJSON, req.SettingsJSON)
		settingsJSON, normErr := normalizeAndValidateInboundSettings(existing.Protocol, merged)
		if normErr != nil {
			writeError(w, http.StatusBadRequest, normErr.Error())
			return
		}
		existing.SettingsJSON = settingsJSON
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.TrafficCoefficient != nil {
		if !database.ValidTrafficCoefficient(*req.TrafficCoefficient) {
			writeError(w, http.StatusBadRequest, "traffic_coefficient must be greater than 0 and at most 10")
			return
		}
		existing.TrafficCoefficient = *req.TrafficCoefficient
	}
	if err := s.store.UpdateInbound(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update inbound")
		return
	}
	updated, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
	}
	_ = s.store.PopulateInboundCoefficient(r.Context(), updated)
	redactInboundSecrets(updated)
	writeJSON(w, http.StatusOK, map[string]any{"inbound": updated})
}

func (s *Server) handleFedToggleInbound(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}
	existing, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if !fedKeyAllowsNode(fedKey, existing.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this inbound")
		return
	}
	existing.Enabled = !existing.Enabled
	if err := s.store.UpdateInbound(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to toggle inbound")
		return
	}
	updated, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
	}
	redactInboundSecrets(updated)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": updated.Enabled, "inbound": updated})
}

func (s *Server) handleFedDeleteInbound(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inbound id")
		return
	}
	existing, err := s.store.GetInboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if !fedKeyAllowsNode(fedKey, existing.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this inbound")
		return
	}
	if err := s.store.DeleteInbound(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete inbound")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleFedListClients(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	clients, err := s.store.ListClients(r.Context(), database.ClientFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}
	filtered := make([]models.Client, 0, len(clients))
	for i := range clients {
		if s.fedKeyAllowsClient(r.Context(), fedKey, &clients[i]) {
			filtered = append(filtered, clients[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": filtered})
}

func (s *Server) findDefaultOwnerAdminID(ctx context.Context) (int64, error) {
	admins, err := s.store.ListAdmins(ctx)
	if err != nil {
		return 0, err
	}
	for _, a := range admins {
		if a.Role == models.RoleSuperAdmin {
			return a.ID, nil
		}
	}
	if len(admins) > 0 {
		return admins[0].ID, nil
	}
	return 0, errors.New("no admin account exists")
}

func (s *Server) handleFedCreateClient(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	var req createClientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client payload")
		return
	}
	req.EmailOrName = strings.TrimSpace(req.EmailOrName)
	if req.InboundID <= 0 || req.EmailOrName == "" {
		writeError(w, http.StatusBadRequest, "inbound_id and email_or_name are required")
		return
	}
	inb, err := s.store.GetInboundByID(r.Context(), req.InboundID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if !fedKeyAllowsNode(fedKey, inb.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for target node")
		return
	}
	for _, extraID := range req.InboundIDs {
		if extraID == req.InboundID {
			continue
		}
		extraInb, extraErr := s.store.GetInboundByID(r.Context(), extraID)
		if extraErr != nil {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		if !fedKeyAllowsNode(fedKey, extraInb.NodeID) {
			writeError(w, http.StatusForbidden, "federation key is not authorized for target node")
			return
		}
	}

	ownerID, err := s.findDefaultOwnerAdminID(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve owner admin")
		return
	}

	maxDevices := req.MaxDevices
	if maxDevices <= 0 {
		maxDevices = 1
	}
	if maxDevices > 10 {
		maxDevices = 10
	}

	existingClients, _ := s.store.ListClients(r.Context(), database.ClientFilter{InboundID: inb.ID})
	cfgJSON, err := generateClientConfigJSON(inb, req.EmailOrName, maxDevices, existingClients)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate client credentials: "+err.Error())
		return
	}
	subToken, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate sub token")
		return
	}
	var expiryTime *time.Time
	if !req.OnHold && strings.TrimSpace(req.ExpiryTime) != "" {
		t, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime))
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, "expiry_time must be RFC3339")
			return
		}
		utc := t.UTC()
		expiryTime = &utc
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	client := &models.Client{
		AdminID:           ownerID,
		InboundID:         inb.ID,
		EmailOrName:       req.EmailOrName,
		SubToken:          subToken,
		ConfigJSON:        cfgJSON,
		TrafficLimitBytes: req.TrafficLimitBytes,
		ExpiryTime:        expiryTime,
		OnHold:            req.OnHold,
		OnHoldDurationSec: req.OnHoldDurationSec,
		MaxDevices:        maxDevices,
		Enabled:           enabled,
	}
	id, err := s.store.CreateClient(r.Context(), client)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create client: "+err.Error())
		return
	}
	created, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created client")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), inb.NodeID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client": created})
}

func (s *Server) handleFedUpdateClient(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	existing, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load client")
		return
	}
	if !s.fedKeyAllowsClient(r.Context(), fedKey, existing) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this client")
		return
	}

	var req updateClientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}
	for _, targetID := range req.InboundIDs {
		targetInb, targetErr := s.store.GetInboundByID(r.Context(), targetID)
		if targetErr != nil {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		if !fedKeyAllowsNode(fedKey, targetInb.NodeID) {
			writeError(w, http.StatusForbidden, "federation key is not authorized for target node")
			return
		}
	}
	if strings.TrimSpace(req.EmailOrName) != "" {
		existing.EmailOrName = strings.TrimSpace(req.EmailOrName)
	}
	if req.TrafficLimitBytes != nil {
		existing.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.OnHold != nil {
		existing.OnHold = *req.OnHold
	}
	if req.OnHoldDurationSec != nil {
		existing.OnHoldDurationSec = *req.OnHoldDurationSec
	}
	if req.ExpiryTime != nil {
		rawExp := strings.TrimSpace(*req.ExpiryTime)
		if rawExp == "" {
			existing.ExpiryTime = nil
		} else {
			t, parseErr := time.Parse(time.RFC3339, rawExp)
			if parseErr != nil {
				writeError(w, http.StatusBadRequest, "expiry_time must be RFC3339")
				return
			}
			utc := t.UTC()
			existing.ExpiryTime = &utc
		}
	}
	if req.MaxDevices != nil && *req.MaxDevices > 0 {
		existing.MaxDevices = *req.MaxDevices
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if err := s.store.UpdateClient(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update client")
		return
	}
	updated, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload client")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), updated.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": updated})
}

func (s *Server) handleFedToggleClient(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	existing, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load client")
		return
	}
	if !s.fedKeyAllowsClient(r.Context(), fedKey, existing) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this client")
		return
	}
	nextEnabled := !existing.Enabled
	if err := s.store.SetClientEnabled(r.Context(), id, nextEnabled); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to toggle client")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": nextEnabled})
}

func (s *Server) handleFedResetClientTraffic(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	existing, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load client")
		return
	}
	if !s.fedKeyAllowsClient(r.Context(), fedKey, existing) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this client")
		return
	}
	if err := s.store.ResetClientTraffic(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset traffic")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (s *Server) handleFedDeleteClient(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	existing, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load client")
		return
	}
	if !s.fedKeyAllowsClient(r.Context(), fedKey, existing) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this client")
		return
	}
	if err := s.store.SoftDeleteClient(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete client")
		return
	}
	if s.hub != nil {
		_ = s.hub.PushSyncState(r.Context(), existing.NodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) handleFedExportClient(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	client, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load client")
		return
	}
	if !s.fedKeyAllowsClient(r.Context(), fedKey, client) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this client")
		return
	}
	inb, err := s.store.GetInboundByID(r.Context(), client.InboundID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	host := inb.NodeHost
	if host == "" {
		host = "127.0.0.1"
	}
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	globalDNS := s.store.GetSettingOrDefault(r.Context(), "global_dns", "1.1.1.1, 8.8.8.8")
	hosts, _ := s.store.ListEnabledInboundHosts(r.Context(), inb.ID)
	items, primaryURI, qrPayload := buildClientExportsWithHosts(client, inb, host, globalDNS, hosts)
	subURL := subserver.SubLink(r.Context(), s.store, s.cfg, client.SubToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"protocol":    inb.Protocol,
		"configs":     items,
		"primary_uri": primaryURI,
		"qr_payload":  qrPayload,
		"sub_url":     subURL,
	})
}

func (s *Server) handleFedListHosts(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	hosts, err := s.store.ListInboundHosts(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load hosts")
		return
	}
	filtered := make([]models.InboundHost, 0, len(hosts))
	for _, h := range hosts {
		if fedKeyAllowsNode(fedKey, h.NodeID) {
			filtered = append(filtered, h)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": filtered})
}

func (s *Server) handleFedCreateHost(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	var req struct {
		InboundID int64    `json:"inbound_id"`
		Remark    string   `json:"remark"`
		Address   string   `json:"address"`
		Port      int      `json:"port"`
		Security  string   `json:"security"`
		SNI       string   `json:"sni"`
		HTTPHost  string   `json:"http_host"`
		Path      string   `json:"path"`
		ALPN      []string `json:"alpn"`
		Enabled   *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid host payload")
		return
	}
	inb, err := s.store.GetInboundByID(r.Context(), req.InboundID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if !fedKeyAllowsNode(fedKey, inb.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for target node")
		return
	}
	if strings.TrimSpace(req.Address) == "" {
		writeError(w, http.StatusBadRequest, "address is required")
		return
	}
	sec := strings.TrimSpace(req.Security)
	if sec == "" {
		sec = "same"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	host := &models.InboundHost{
		ID:        uuid.NewString(),
		InboundID: req.InboundID,
		Remark:    strings.TrimSpace(req.Remark),
		Address:   strings.TrimSpace(req.Address),
		Port:      req.Port,
		Security:  sec,
		SNI:       strings.TrimSpace(req.SNI),
		HTTPHost:  strings.TrimSpace(req.HTTPHost),
		Path:      strings.TrimSpace(req.Path),
		ALPN:      req.ALPN,
		Enabled:   enabled,
	}
	created, err := s.store.CreateInboundHost(r.Context(), host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create host")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"host": created})
}

func (s *Server) handleFedUpdateHost(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load host")
		return
	}
	if !fedKeyAllowsNode(fedKey, existing.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this host")
		return
	}
	var req struct {
		Remark   string   `json:"remark"`
		Address  string   `json:"address"`
		Port     *int     `json:"port"`
		Security string   `json:"security"`
		SNI      string   `json:"sni"`
		HTTPHost string   `json:"http_host"`
		Path     string   `json:"path"`
		ALPN     []string `json:"alpn"`
		Enabled  *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid host update payload")
		return
	}
	if req.Remark != "" {
		existing.Remark = strings.TrimSpace(req.Remark)
	}
	if req.Address != "" {
		existing.Address = strings.TrimSpace(req.Address)
	}
	if req.Port != nil {
		existing.Port = *req.Port
	}
	if req.Security != "" {
		existing.Security = strings.TrimSpace(req.Security)
	}
	if req.SNI != "" {
		existing.SNI = strings.TrimSpace(req.SNI)
	}
	if req.HTTPHost != "" {
		existing.HTTPHost = strings.TrimSpace(req.HTTPHost)
	}
	if req.Path != "" {
		existing.Path = strings.TrimSpace(req.Path)
	}
	if req.ALPN != nil {
		existing.ALPN = req.ALPN
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if err := s.store.UpdateInboundHost(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update host")
		return
	}
	updated, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload host")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": updated})
}

func (s *Server) handleFedDeleteHost(w http.ResponseWriter, r *http.Request) {
	fedKey, ok := federationKeyFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "federation key required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load host")
		return
	}
	if !fedKeyAllowsNode(fedKey, existing.NodeID) {
		writeError(w, http.StatusForbidden, "federation key is not authorized for this host")
		return
	}
	if err := s.store.DeleteInboundHost(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete host")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func ensureJSONRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}
