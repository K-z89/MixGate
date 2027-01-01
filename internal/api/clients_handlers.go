package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/nodeagent/classicvpn"
	"mixgate/internal/nodeagent/mtproto"
	"mixgate/internal/nodeagent/wg"
	"mixgate/internal/nodeagent/xray"
	"mixgate/internal/subserver"
	"mixgate/internal/wgconf"
)

type createClientRequest struct {
	InboundID         int64             `json:"inbound_id"`
	InboundIDs        flexibleInt64List `json:"inbound_ids"`
	GroupID           *int64            `json:"group_id"`
	Note              string            `json:"note"`
	EmailOrName       string            `json:"email_or_name"`
	TrafficLimitBytes int64             `json:"traffic_limit_bytes"`
	ExpiryTime        string            `json:"expiry_time"`
	OnHold            bool              `json:"on_hold"`
	OnHoldDurationSec int64             `json:"on_hold_duration_sec"`
	MaxDevices        int               `json:"max_devices"`
	Enabled           *bool             `json:"enabled"`
}

type updateClientRequest struct {
	InboundIDs        flexibleInt64List `json:"inbound_ids"`
	GroupID           *int64            `json:"group_id"`
	Note              *string           `json:"note"`
	EmailOrName       string            `json:"email_or_name"`
	TrafficLimitBytes *int64            `json:"traffic_limit_bytes"`
	ExpiryTime        *string           `json:"expiry_time"`
	OnHold            *bool             `json:"on_hold"`
	OnHoldDurationSec *int64            `json:"on_hold_duration_sec"`
	MaxDevices        *int              `json:"max_devices"`
	Enabled           *bool             `json:"enabled"`
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	searchQuery := r.URL.Query().Get("q")
	if strings.TrimSpace(searchQuery) == "" {
		searchQuery = r.URL.Query().Get("search")
	}
	if len([]rune(searchQuery)) > 128 {
		searchQuery = string([]rune(searchQuery)[:128])
	}

	filter := database.ClientFilter{
		Status: r.URL.Query().Get("status"),
		Search: searchQuery,
		Sort:   r.URL.Query().Get("sort"),
	}
	if raw := r.URL.Query().Get("node_id"); raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "invalid node_id")
			return
		}
		filter.NodeID = parsed
	}
	if raw := r.URL.Query().Get("inbound_id"); raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "invalid inbound_id")
			return
		}
		filter.InboundID = parsed
	}
	if raw := r.URL.Query().Get("group_id"); raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "invalid group_id")
			return
		}
		filter.GroupID = parsed
	}
	if admin.Role != models.RoleSuperAdmin {
		filter.AdminID = admin.ID
	}

	clients, err := s.store.ListClients(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		filtered := make([]models.Client, 0, len(clients))
		for i := range clients {
			if s.canAccessClient(r.Context(), admin, &clients[i]) {
				filtered = append(filtered, clients[i])
			}
		}
		clients = filtered
	}
	if s.hub != nil {
		for i := range clients {
			s.enrichClientOnlineState(&clients[i])
		}
	}
	page, ok := paginateList(w, r, clients)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": page})
}

func (s *Server) enrichClientOnlineState(c *models.Client) {
	if c == nil || s.hub == nil {
		return
	}
	ips, cnt, ipNodes := s.hub.GetClientOnlineSnapshot(c.ID)
	if cnt > 0 || len(ips) > 0 {
		c.Online = true
		c.OnlineIPs = ips
		c.OnlineDeviceCount = cnt
		c.OnlineIPNodes = ipNodes
	} else if c.Online && c.OnlineDeviceCount == 0 {
		if len(c.OnlineIPs) > 0 {
			c.OnlineDeviceCount = len(c.OnlineIPs)
		} else {
			c.OnlineDeviceCount = 1
		}
	}
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin && !s.canAccessClient(r.Context(), admin, client) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	attached, aErr := s.store.ListClientInboundsByClient(r.Context(), client.ID)
	if aErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to load client inbounds")
		return
	}
	client.AttachedInbounds = attached
	ids := make([]int64, 0, len(attached))
	for _, ci := range attached {
		ids = append(ids, ci.InboundID)
	}
	client.InboundIDs = ids
	s.enrichClientOnlineState(client)
	writeJSON(w, http.StatusOK, map[string]any{"client": client})
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req createClientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client payload")
		return
	}
	req.EmailOrName = stripControlChars(req.EmailOrName)
	targetInboundIDs := make([]int64, 0, len(req.InboundIDs)+1)
	seenInb := make(map[int64]bool)
	for _, id := range req.InboundIDs {
		if id > 0 && !seenInb[id] {
			seenInb[id] = true
			targetInboundIDs = append(targetInboundIDs, id)
		}
	}
	if req.InboundID > 0 && !seenInb[req.InboundID] {
		seenInb[req.InboundID] = true
		targetInboundIDs = append([]int64{req.InboundID}, targetInboundIDs...)
	}
	if len(targetInboundIDs) == 0 || req.EmailOrName == "" {
		writeError(w, http.StatusBadRequest, "at least one inbound_id (or inbound_ids) and email_or_name are required")
		return
	}
	if len(req.EmailOrName) > 128 || len(req.Note) > 1024 || len(targetInboundIDs) > 100 {
		writeError(w, http.StatusBadRequest, "email_or_name, note, or inbound_ids is too large")
		return
	}
	if req.GroupID != nil && *req.GroupID < 0 {
		writeError(w, http.StatusBadRequest, "group_id must be positive")
		return
	}

	inboundsList := make([]*models.Inbound, 0, len(targetInboundIDs))
	for _, inbID := range targetInboundIDs {
		inb, err := s.store.GetInboundByID(r.Context(), inbID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, fmt.Sprintf("inbound %d not found", inbID))
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to load inbound")
			return
		}
		if admin.Role != models.RoleSuperAdmin {
			if !admin.Permissions.CanCreateClient {
				writeError(w, http.StatusForbidden, "permission denied: cannot create clients")
				return
			}
			if err := s.checkResellerCanCreateClient(r, admin, inb); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		inboundsList = append(inboundsList, inb)
	}

	if req.GroupID != nil && *req.GroupID > 0 {
		if _, status, loadErr := s.loadAccessibleClientGroup(r.Context(), admin, *req.GroupID); loadErr != nil {
			writeError(w, status, "client group not found")
			return
		}
	}

	if req.TrafficLimitBytes < 0 || req.OnHoldDurationSec < 0 || req.OnHoldDurationSec > 3153600000 {
		writeError(w, http.StatusBadRequest, "traffic_limit_bytes or on_hold_duration_sec is out of range")
		return
	}
	if req.MaxDevices < 0 || req.MaxDevices > 10 {
		writeError(w, http.StatusBadRequest, "max_devices must be between 1 and 10")
		return
	}
	maxDevices := req.MaxDevices
	if maxDevices == 0 {
		maxDevices = 1
	}

	perInboundCfg := make([]string, len(inboundsList))
	for idx, inb := range inboundsList {
		cfgJSON, err := s.generateConfigForInbound(r.Context(), inb, req.EmailOrName, maxDevices)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate client credentials: "+err.Error())
			return
		}
		perInboundCfg[idx] = cfgJSON
	}

	subToken, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate subscription token")
		return
	}

	var expiryTime *time.Time
	if !req.OnHold && strings.TrimSpace(req.ExpiryTime) != "" {
		t, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime))
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, "expiry_time must be RFC3339 format")
			return
		}
		utc := t.UTC()
		expiryTime = &utc
	}

	if admin.Role != models.RoleSuperAdmin {
		if err := checkResellerClientExpiry(admin, expiryTime, req.OnHold, req.OnHoldDurationSec, nil); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	var groupID *int64
	if req.GroupID != nil && *req.GroupID > 0 {
		v := *req.GroupID
		groupID = &v
	}

	primaryInb := inboundsList[0]
	client := &models.Client{
		AdminID:           admin.ID,
		InboundID:         primaryInb.ID,
		GroupID:           groupID,
		Note:              strings.TrimSpace(req.Note),
		EmailOrName:       req.EmailOrName,
		SubToken:          subToken,
		ConfigJSON:        perInboundCfg[0],
		TrafficLimitBytes: req.TrafficLimitBytes,
		ExpiryTime:        expiryTime,
		OnHold:            req.OnHold,
		OnHoldDurationSec: req.OnHoldDurationSec,
		MaxDevices:        maxDevices,
		Enabled:           enabled,
	}

	id, err := s.store.CreateClientWithQuotaCheck(r.Context(), admin.ID, admin.Role != models.RoleSuperAdmin, client)
	if err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create client: "+err.Error())
		return
	}

	nodesToSync := map[int64]bool{primaryInb.NodeID: true}
	for idx := 1; idx < len(inboundsList); idx++ {
		inb := inboundsList[idx]
		if _, err := s.store.UpsertClientInbound(r.Context(), &models.ClientInbound{
			ClientID:   id,
			InboundID:  inb.ID,
			ConfigJSON: perInboundCfg[idx],
			Enabled:    enabled,
		}); err != nil {
			_ = s.store.SoftDeleteClient(r.Context(), id)
			nodesToSync[inb.NodeID] = true
			s.syncNodeSet(r.Context(), nodesToSync)
			writeError(w, http.StatusInternalServerError, "failed to attach all requested inbounds")
			return
		}
		nodesToSync[inb.NodeID] = true
	}

	created, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created client")
		return
	}

	s.syncNodeSet(r.Context(), nodesToSync)
	if s.events != nil {
		s.events.Publish(events.Event{
			Type:    events.ClientCreated,
			Key:     fmt.Sprintf("client-%d", created.ID),
			Title:   "Client created",
			Message: fmt.Sprintf("Client %s created on %d inbound(s)", created.EmailOrName, len(inboundsList)),
			Data:    map[string]any{"client_id": created.ID, "name": created.EmailOrName, "admin_id": admin.ID, "inbound_id": primaryInb.ID, "inbound_ids": targetInboundIDs},
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client": created})
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin {
		if !admin.Permissions.CanEditClient || !s.canAccessClient(r.Context(), admin, existing) {
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}
	}

	var req updateClientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update payload")
		return
	}

	nodesToSync := make(map[int64]bool)
	s.collectClientNodes(r.Context(), existing.ID, nodesToSync)
	original := *existing
	if existing.GroupID != nil {
		groupID := *existing.GroupID
		original.GroupID = &groupID
	}
	if existing.ExpiryTime != nil {
		expiry := *existing.ExpiryTime
		original.ExpiryTime = &expiry
	}

	if strings.TrimSpace(req.EmailOrName) != "" {
		name := stripControlChars(req.EmailOrName)
		if name == "" || len(name) > 128 {
			writeError(w, http.StatusBadRequest, "email_or_name must be 1 to 128 characters")
			return
		}
		existing.EmailOrName = name
	}
	if req.GroupID != nil {
		if *req.GroupID <= 0 {
			existing.GroupID = nil
		} else {
			if _, status, loadErr := s.loadAccessibleClientGroup(r.Context(), admin, *req.GroupID); loadErr != nil {
				writeError(w, status, "client group not found")
				return
			}
			v := *req.GroupID
			existing.GroupID = &v
		}
	}
	if req.Note != nil {
		if len(*req.Note) > 1024 {
			writeError(w, http.StatusBadRequest, "note must be 1024 characters or fewer")
			return
		}
		existing.Note = strings.TrimSpace(*req.Note)
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "traffic_limit_bytes cannot be negative")
			return
		}
		existing.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.OnHold != nil {
		existing.OnHold = *req.OnHold
	}
	if req.OnHoldDurationSec != nil {
		if *req.OnHoldDurationSec < 0 || *req.OnHoldDurationSec > 3153600000 {
			writeError(w, http.StatusBadRequest, "on_hold_duration_sec is out of range")
			return
		}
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
	if req.MaxDevices != nil {
		if *req.MaxDevices < 1 || *req.MaxDevices > 10 {
			writeError(w, http.StatusBadRequest, "max_devices must be between 1 and 10")
			return
		}
		existing.MaxDevices = *req.MaxDevices
	}
	if req.Enabled != nil {
		if *req.Enabled && admin.Role != models.RoleSuperAdmin {
			if err := checkResellerTrafficAndExpiry(admin); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
			if err := checkResellerClientExpiry(admin, existing.ExpiryTime, existing.OnHold, existing.OnHoldDurationSec, existing.FirstConnectedAt); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		existing.Enabled = *req.Enabled
	}

	type pendingClientAttachment struct {
		inbound *models.Inbound
		config  string
	}
	pendingAttachments := make([]pendingClientAttachment, 0)
	detachments := make([]models.ClientInbound, 0)
	if req.InboundIDs != nil {
		if len(req.InboundIDs) == 0 || len(req.InboundIDs) > 100 {
			writeError(w, http.StatusBadRequest, "inbound_ids must contain 1 to 100 inbounds")
			return
		}
		desiredSet := make(map[int64]bool, len(req.InboundIDs))
		for _, inbID := range req.InboundIDs {
			desiredSet[inbID] = true
		}
		existingByInbound := make(map[int64]models.ClientInbound, len(existing.AttachedInbounds))
		for _, ai := range existing.AttachedInbounds {
			existingByInbound[ai.InboundID] = ai
		}
		for _, inbID := range req.InboundIDs {
			if _, already := existingByInbound[inbID]; already {
				continue
			}
			inb, err := s.store.GetInboundByID(r.Context(), inbID)
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("inbound %d not found", inbID))
				return
			}
			if admin.Role != models.RoleSuperAdmin {
				if err := s.checkResellerCanUseInbound(admin, inb); err != nil {
					writeError(w, http.StatusForbidden, err.Error())
					return
				}
			}
			cfgJSON, err := s.generateConfigForInbound(r.Context(), inb, existing.EmailOrName, existing.MaxDevices)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to provision inbound credentials")
				return
			}
			pendingAttachments = append(pendingAttachments, pendingClientAttachment{inbound: inb, config: cfgJSON})
			nodesToSync[inb.NodeID] = true
		}
		for oldInbID, oldCI := range existingByInbound {
			if !desiredSet[oldInbID] {
				detachments = append(detachments, oldCI)
				nodesToSync[oldCI.NodeID] = true
			}
		}
		if !desiredSet[existing.InboundID] {
			newPrimaryID := req.InboundIDs[0]
			existing.InboundID = newPrimaryID
			if ci, ok := existingByInbound[newPrimaryID]; ok {
				existing.ConfigJSON = ci.ConfigJSON
			} else {
				for _, pending := range pendingAttachments {
					if pending.inbound.ID == newPrimaryID {
						existing.ConfigJSON = pending.config
						break
					}
				}
			}
		}
	}

	if err := s.store.UpdateClientWithQuotaCheck(r.Context(), existing, admin.Role != models.RoleSuperAdmin); err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update client")
		return
	}
	attachedNow := make([]models.ClientInbound, 0, len(pendingAttachments))
	detachedNow := make([]models.ClientInbound, 0, len(detachments))
	rollbackAttachments := func() {
		for _, attached := range attachedNow {
			_ = s.store.DeleteClientInbound(r.Context(), existing.ID, attached.InboundID)
		}
		for _, detached := range detachedNow {
			_, _ = s.store.UpsertClientInbound(r.Context(), &models.ClientInbound{ClientID: existing.ID, InboundID: detached.InboundID, ConfigJSON: detached.ConfigJSON, Enabled: detached.Enabled})
		}
		_ = s.store.UpdateClient(r.Context(), &original)
		s.syncNodeSet(r.Context(), nodesToSync)
	}
	for _, pending := range pendingAttachments {
		if _, err := s.store.UpsertClientInbound(r.Context(), &models.ClientInbound{ClientID: existing.ID, InboundID: pending.inbound.ID, ConfigJSON: pending.config, Enabled: existing.Enabled}); err != nil {
			rollbackAttachments()
			writeError(w, http.StatusInternalServerError, "failed to attach all requested inbounds")
			return
		}
		attachedNow = append(attachedNow, models.ClientInbound{ClientID: existing.ID, InboundID: pending.inbound.ID, ConfigJSON: pending.config, Enabled: existing.Enabled})
	}
	for _, detached := range detachments {
		if err := s.store.DeleteClientInbound(r.Context(), existing.ID, detached.InboundID); err != nil {
			rollbackAttachments()
			writeError(w, http.StatusInternalServerError, "failed to detach all requested inbounds")
			return
		}
		detachedNow = append(detachedNow, detached)
	}
	updated, err := s.store.GetClientByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload client")
		return
	}
	s.collectClientNodes(r.Context(), updated.ID, nodesToSync)
	s.syncNodeSet(r.Context(), nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{"client": updated})
}

func (s *Server) handleResetClientTraffic(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin && (!admin.Permissions.CanEditClient || !s.canAccessClient(r.Context(), admin, existing)) {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	if err := s.store.ResetClientTrafficWithQuotaCheck(r.Context(), id, admin.Role != models.RoleSuperAdmin); err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to reset traffic")
		return
	}
	nodesToSync := make(map[int64]bool)
	s.collectClientNodes(r.Context(), existing.ID, nodesToSync)
	s.syncNodeSet(r.Context(), nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (s *Server) handleToggleClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin && (!admin.Permissions.CanEditClient || !s.canAccessClient(r.Context(), admin, existing)) {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	nextEnabled := !existing.Enabled
	if nextEnabled && admin.Role != models.RoleSuperAdmin {
		if err := checkResellerTrafficAndExpiry(admin); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		if err := checkResellerClientExpiry(admin, existing.ExpiryTime, existing.OnHold, existing.OnHoldDurationSec, existing.FirstConnectedAt); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	if err := s.store.SetClientEnabled(r.Context(), id, nextEnabled); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to toggle client")
		return
	}
	nodesToSync := make(map[int64]bool)
	s.collectClientNodes(r.Context(), existing.ID, nodesToSync)
	s.syncNodeSet(r.Context(), nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": nextEnabled})
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin && (!admin.Permissions.CanDeleteClient || !s.canAccessClient(r.Context(), admin, existing)) {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	nodesToSync := make(map[int64]bool)
	s.collectClientNodes(r.Context(), existing.ID, nodesToSync)
	if err := s.store.SoftDeleteClient(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete client")
		return
	}
	s.syncNodeSet(r.Context(), nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

type exportedConfigItem = models.ExportedConfigItem

type fullClientExport struct {
	Inbound    *models.Inbound
	Items      []exportedConfigItem
	Bindings   []models.RemoteClientBinding
	PrimaryURI string
	QRPayload  string
}

func (s *Server) buildFullClientExport(ctx context.Context, client *models.Client) (*fullClientExport, error) {
	attached, err := s.store.ListClientInboundsByClient(ctx, client.ID)
	if err != nil {
		return nil, err
	}
	if len(attached) == 0 {
		attached = []models.ClientInbound{{
			ClientID:   client.ID,
			InboundID:  client.InboundID,
			ConfigJSON: client.ConfigJSON,
			Enabled:    true,
		}}
	}

	globalDNS := s.store.GetSettingOrDefault(ctx, "global_dns", "1.1.1.1, 8.8.8.8")
	remarkSettings := RemarkSettings{
		Model:  s.store.GetSettingOrDefault(ctx, "remark_model", DefaultRemarkModel),
		Preset: s.store.GetSettingOrDefault(ctx, "remark_preset", DefaultRemarkPreset),
	}
	type resolvedAttachment struct {
		ci  models.ClientInbound
		inb *models.Inbound
	}
	resolved := make([]resolvedAttachment, 0, len(attached))
	for _, ci := range attached {
		if !ci.Enabled {
			continue
		}
		inb, err := s.store.GetInboundByID(ctx, ci.InboundID)
		if err != nil || inb == nil {
			return nil, fmt.Errorf("load attached inbound %d: %w", ci.InboundID, err)
		}
		resolved = append(resolved, resolvedAttachment{ci: ci, inb: inb})
	}
	sort.SliceStable(resolved, func(i, j int) bool {
		if resolved[i].inb.SubOrder != resolved[j].inb.SubOrder {
			return resolved[i].inb.SubOrder < resolved[j].inb.SubOrder
		}
		if !resolved[i].inb.CreatedAt.Equal(resolved[j].inb.CreatedAt) {
			return resolved[i].inb.CreatedAt.Before(resolved[j].inb.CreatedAt)
		}
		return resolved[i].inb.ID < resolved[j].inb.ID
	})

	var primaryInb *models.Inbound
	allItems := make([]exportedConfigItem, 0)
	primaryURI := ""
	qrPayload := ""

	for _, entry := range resolved {
		ci := entry.ci
		inb := entry.inb
		if primaryInb == nil {
			primaryInb = inb
		}
		host := inb.NodeHost
		if host == "" {
			host = "127.0.0.1"
		}
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}

		clientCopy := *client
		clientCopy.InboundID = inb.ID
		if ci.ConfigJSON != "" && ci.ConfigJSON != "{}" {
			clientCopy.ConfigJSON = ci.ConfigJSON
		}

		hosts, hostErr := s.store.ListEnabledInboundHosts(ctx, inb.ID)
		if hostErr != nil {
			return nil, hostErr
		}
		inbItems, pURI, qPayload := buildClientExportsWithHostsAndRemark(&clientCopy, inb, host, globalDNS, hosts, remarkSettings)
		for idx := range inbItems {
			inbItems[idx].InboundID = inb.ID
			inbItems[idx].InboundTag = inb.Tag
			inbItems[idx].Protocol = inb.Protocol
		}
		if primaryURI == "" && pURI != "" {
			primaryURI = pURI
			qrPayload = qPayload
		}
		allItems = append(allItems, inbItems...)
	}

	if primaryInb == nil {
		var err error
		primaryInb, err = s.store.GetInboundByID(ctx, client.InboundID)
		if err != nil {
			return nil, err
		}
	}

	bindings, err := s.store.ListRemoteClientBindingsByClient(ctx, client.ID)
	if err != nil {
		return nil, err
	}
	for _, b := range bindings {
		if !b.Enabled {
			continue
		}
		for idx, rawURI := range b.ShareLinks {
			proto := detectURIProtocol(rawURI)
			label := fmt.Sprintf("%s · %s", b.NodePanelName, strings.ToUpper(proto))
			if len(b.ShareLinks) > 1 {
				label = fmt.Sprintf("%s #%d", label, idx+1)
			}
			allItems = append(allItems, exportedConfigItem{
				Label:           label,
				Protocol:        proto,
				Filename:        fmt.Sprintf("%s-%s-%d.txt", sanitizeFilename(b.NodePanelName), sanitizeFilename(b.RemoteEmail), idx+1),
				Content:         rawURI,
				ShareURI:        rawURI,
				IsRemote:        true,
				RemotePanelName: b.NodePanelName,
				RemotePanelType: b.NodePanelType,
				RemoteProtocol:  proto,
			})
		}
	}

	return &fullClientExport{
		Inbound:    primaryInb,
		Items:      allItems,
		Bindings:   bindings,
		PrimaryURI: primaryURI,
		QRPayload:  qrPayload,
	}, nil
}

func (s *Server) ExportClient(ctx context.Context, client *models.Client) ([]models.ExportedConfigItem, error) {
	full, err := s.buildFullClientExport(ctx, client)
	if err != nil {
		return nil, err
	}
	return full.Items, nil
}

func (s *Server) handleExportClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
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
	if admin.Role != models.RoleSuperAdmin && !s.canAccessClient(r.Context(), admin, client) {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	full, err := s.buildFullClientExport(r.Context(), client)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}

	secBadge, netBadge, warnings := inspectInboundExportMetadata(full.Inbound)

	writeJSON(w, http.StatusOK, map[string]any{
		"protocol":        full.Inbound.Protocol,
		"security":        secBadge,
		"network":         netBadge,
		"warnings":        warnings,
		"configs":         full.Items,
		"remote_bindings": full.Bindings,
		"primary_uri":     full.PrimaryURI,
		"qr_payload":      full.QRPayload,
		"sub_url":         subserver.SubLink(r.Context(), s.store, s.cfg, client.SubToken),
		"sub_page_url":    subserver.SubLink(r.Context(), s.store, s.cfg, client.SubToken) + "?format=html",
	})
}

func inspectInboundExportMetadata(inb *models.Inbound) (security string, network string, warnings []string) {
	warnings = make([]string, 0)
	if inb == nil {
		return "", "", warnings
	}
	switch inb.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2":
		settings, _ := xray.ParseInboundSettings([]byte(inb.SettingsJSON))
		netType := xray.NormalizeNetwork(settings.Stream.Network)
		if netType == "raw" {
			netType = "tcp"
		}
		sec := xray.NormalizeSecurity(settings.Stream.Security)
		if inb.Protocol == "hysteria2" {
			netType = "udp"
			sec = "tls"
		}
		if sec == "reality" {
			if strings.TrimSpace(settings.Stream.Reality.PublicKey) == "" {
				warnings = append(warnings, "REALITY public key (pbk) is missing on this inbound; edit the inbound and regenerate REALITY keys.")
			}
			if len(settings.Stream.Reality.ServerNames) == 0 && strings.TrimSpace(settings.Stream.Reality.Dest) == "" {
				warnings = append(warnings, "REALITY SNI / target dest is missing on this inbound.")
			}
		}
		return sec, netType, warnings
	case "wireguard", "amneziawg":
		return "noise", "udp", warnings
	case "mtproto":
		return "faketls", "tcp", warnings
	default:
		return "none", "tcp", warnings
	}
}

func detectURIProtocol(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(lower, "://"); idx > 0 {
		scheme := lower[:idx]
		if scheme == "ss" {
			return "shadowsocks"
		}
		return scheme
	}
	return "proxy"
}

func (s *Server) checkResellerCanCreateClient(r *http.Request, admin *models.Admin, inb *models.Inbound) error {
	if err := checkResellerTrafficAndExpiry(admin); err != nil {
		return err
	}
	if admin.MaxClients > 0 {
		count, err := s.store.CountAdminActiveClients(r.Context(), admin.ID)
		if err != nil {
			return errors.New("failed to verify reseller client quota")
		}
		if count >= admin.MaxClients {
			return errors.New("reseller max_clients quota reached")
		}
	}
	if len(admin.Permissions.AllowedNodes) > 0 {
		found := false
		for _, id := range admin.Permissions.AllowedNodes {
			if id == inb.NodeID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("reseller is not permitted on this node")
		}
	}
	if len(admin.Permissions.AllowedInbounds) > 0 {
		found := false
		for _, id := range admin.Permissions.AllowedInbounds {
			if id == inb.ID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("reseller is not permitted on this inbound")
		}
	}
	return nil
}

func checkResellerClientExpiry(admin *models.Admin, expiry *time.Time, onHold bool, onHoldDurationSec int64, firstConnectedAt *time.Time) error {
	if admin == nil || admin.Role == models.RoleSuperAdmin || admin.ExpiresAt == nil {
		return nil
	}
	if onHold && firstConnectedAt == nil {
		if onHoldDurationSec <= 0 {
			return errors.New("client expiry exceeds the reseller expiry limit")
		}
		remaining := time.Until(*admin.ExpiresAt)
		if remaining < 0 || onHoldDurationSec > int64(remaining/time.Second) {
			return errors.New("client expiry exceeds the reseller expiry limit")
		}
		return nil
	}
	if expiry == nil || expiry.After(*admin.ExpiresAt) {
		return errors.New("client expiry exceeds the reseller expiry limit")
	}
	return nil
}

func checkResellerTrafficAndExpiry(admin *models.Admin) error {
	if admin.ExpiresAt != nil && time.Now().UTC().After(*admin.ExpiresAt) {
		return errors.New("reseller account has expired")
	}
	if admin.TrafficLimitBytes > 0 && admin.TrafficUsedBytes >= admin.TrafficLimitBytes {
		return errors.New("reseller traffic_limit_bytes quota exhausted")
	}
	return nil
}

func generateClientConfigJSON(inb *models.Inbound, name string, maxDevices int, existing []models.Client) (string, error) {
	switch inb.Protocol {
	case "wireguard", "amneziawg":
		var settings wg.InboundSettings
		if strings.TrimSpace(inb.SettingsJSON) != "" {
			if err := json.Unmarshal([]byte(inb.SettingsJSON), &settings); err != nil {
				return "", fmt.Errorf("parse wireguard inbound settings: %w", err)
			}
		}
		baseCIDR := settings.AddressCIDR
		if baseCIDR == "" {
			baseCIDR = "10.66.66.1/24"
		}
		usedIPs, err := collectUsedWGIPs(existing)
		if err != nil {
			return "", err
		}
		priv, pub, psk, err := generateWireGuardKeypair()
		if err != nil {
			return "", err
		}
		ip := allocateNextIP(baseCIDR, usedIPs)
		if ip == "" {
			return "", fmt.Errorf("no free wireguard ip available in %s", baseCIDR)
		}
		peer := wg.PeerKeypair{
			DeviceName:   "device-1",
			PrivateKey:   priv,
			PublicKey:    pub,
			PresharedKey: psk,
			AssignedIP:   ip,
		}
		cfg := wg.ClientConfig{
			PublicKey:    peer.PublicKey,
			PrivateKey:   peer.PrivateKey,
			PresharedKey: peer.PresharedKey,
			AssignedIP:   peer.AssignedIP,
			Peers:        []wg.PeerKeypair{peer},
		}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "vless", "vmess":
		inbSettings, parseErr := xray.ParseInboundSettings([]byte(inb.SettingsJSON))
		if parseErr != nil {
			return "", fmt.Errorf("parse xray inbound settings: %w", parseErr)
		}
		flow := ""
		if inb.Protocol == "vless" {
			flow = xray.EffectiveFlowWithSecurity("vless", inbSettings.Stream.Network, inbSettings.Stream.Security, inbSettings.Flow)
		}
		cfg := xray.ClientConfig{UUID: uuid.NewString(), Flow: flow}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "trojan", "hysteria2":
		pass, err := crypto.RandomPassword(20)
		if err != nil {
			return "", err
		}
		cfg := xray.ClientConfig{Password: pass}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "shadowsocks":
		var inbSettings xray.InboundSettings
		if strings.TrimSpace(inb.SettingsJSON) != "" {
			if err := json.Unmarshal([]byte(inb.SettingsJSON), &inbSettings); err != nil {
				return "", fmt.Errorf("parse shadowsocks inbound settings: %w", err)
			}
		}
		var pass string
		if strings.HasPrefix(inbSettings.SSMethod, "2022-blake3-") {
			size := 16
			if strings.Contains(inbSettings.SSMethod, "256") || strings.Contains(inbSettings.SSMethod, "chacha20") {
				size = 32
			}
			buf := make([]byte, size)
			if _, err := rand.Read(buf); err != nil {
				return "", err
			}
			pass = base64.StdEncoding.EncodeToString(buf)
		} else {
			var err error
			pass, err = crypto.RandomPassword(20)
			if err != nil {
				return "", err
			}
		}
		cfg := xray.ClientConfig{Password: pass}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "socks5", "http", "l2tp_ipsec", "ikev2", "openvpn":
		pass, err := crypto.RandomPassword(16)
		if err != nil {
			return "", err
		}
		safeUser := sanitizeFilename(strings.ToLower(name))
		if strings.Trim(safeUser, "_-.") == "" || safeUser == "config" {
			suffix, suffixErr := crypto.RandomTokenHex(4)
			if suffixErr != nil {
				return "", suffixErr
			}
			safeUser = "user-" + suffix
		}
		for _, existingClient := range existing {
			var existingCfg classicvpn.ClientConfig
			if json.Unmarshal([]byte(existingClient.ConfigJSON), &existingCfg) == nil && strings.EqualFold(existingCfg.Username, safeUser) {
				suffix, suffixErr := crypto.RandomTokenHex(3)
				if suffixErr != nil {
					return "", suffixErr
				}
				safeUser = safeUser + "-" + suffix
				break
			}
		}
		cfg := classicvpn.ClientConfig{Username: safeUser, Password: pass}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "mtproto":
		var settings mtproto.InboundSettings
		if strings.TrimSpace(inb.SettingsJSON) != "" {
			if err := json.Unmarshal([]byte(inb.SettingsJSON), &settings); err != nil {
				return "", fmt.Errorf("parse mtproto inbound settings: %w", err)
			}
		}
		cfg := mtproto.ClientConfig{
			BareSecret: settings.BareSecret,
			Secret:     settings.Secret,
			AdTag:      settings.AdTag,
		}
		raw, err := json.Marshal(cfg)
		return string(raw), err

	case "dokodemo":
		return "{}", nil
	default:
		return "", fmt.Errorf("unsupported client protocol: %s", inb.Protocol)
	}
}

func collectUsedWGIPs(existing []models.Client) (map[string]bool, error) {
	used := make(map[string]bool)
	for _, cl := range existing {
		raw := strings.TrimSpace(cl.ConfigJSON)
		if raw == "" || raw == "{}" {
			continue
		}
		var cc wg.ClientConfig
		if err := json.Unmarshal([]byte(raw), &cc); err != nil {
			return nil, fmt.Errorf("parse existing wireguard client %d config: %w", cl.ID, err)
		}
		if cc.AssignedIP != "" {
			used[cc.AssignedIP] = true
		}
		for _, peer := range cc.Peers {
			if peer.AssignedIP != "" {
				used[peer.AssignedIP] = true
			}
		}
	}
	return used, nil
}

var wgIPAllocMu sync.Mutex
var wgIPReservations = make(map[string]time.Time)

const wgIPReservationTTL = 5 * time.Minute

func normalizeWGIPKey(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if ip, _, err := net.ParseCIDR(raw); err == nil && ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), true
		}
		return ip.String(), true
	}
	if ip := net.ParseIP(raw); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), true
		}
		return ip.String(), true
	}
	return "", false
}

func allocateNextIP(baseCIDR string, used map[string]bool) string {
	serverIP, ipNet, err := net.ParseCIDR(strings.TrimSpace(baseCIDR))
	if err != nil || serverIP == nil || ipNet == nil {
		return ""
	}
	server4 := serverIP.To4()
	network4 := ipNet.IP.To4()
	if server4 == nil || network4 == nil {
		return ""
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones > 30 {
		return ""
	}
	network := uint32(network4[0])<<24 | uint32(network4[1])<<16 | uint32(network4[2])<<8 | uint32(network4[3])
	server := uint32(server4[0])<<24 | uint32(server4[1])<<16 | uint32(server4[2])<<8 | uint32(server4[3])
	hostCount := uint32(1) << uint(32-ones)
	broadcast := network + hostCount - 1

	wgIPAllocMu.Lock()
	defer wgIPAllocMu.Unlock()
	now := time.Now()
	for key, reservedAt := range wgIPReservations {
		if now.Sub(reservedAt) > wgIPReservationTTL {
			delete(wgIPReservations, key)
		}
	}
	taken := make(map[string]bool, len(used))
	for raw := range used {
		if key, ok := normalizeWGIPKey(raw); ok {
			taken[key] = true
		}
	}
	subnetKey := ipNet.String()
	for offset := uint32(1); offset < hostCount-1; offset++ {
		candidate := network + offset
		if candidate == server || candidate == broadcast {
			continue
		}
		candidateIP := net.IPv4(byte(candidate>>24), byte(candidate>>16), byte(candidate>>8), byte(candidate)).String()
		if taken[candidateIP] {
			continue
		}
		if _, reserved := wgIPReservations[subnetKey+"|"+candidateIP]; reserved {
			continue
		}
		wgIPReservations[subnetKey+"|"+candidateIP] = now
		if used != nil {
			used[candidateIP+"/32"] = true
		}
		return candidateIP + "/32"
	}
	return ""
}

func buildClientExports(client *models.Client, inb *models.Inbound, host, globalDNS string) ([]exportedConfigItem, string, string) {
	return buildClientExportsWithHosts(client, inb, host, globalDNS, nil)
}

func buildClientExportsWithHosts(client *models.Client, inb *models.Inbound, fallbackHost, globalDNS string, hosts []models.InboundHost) ([]exportedConfigItem, string, string) {
	return buildClientExportsWithHostsAndRemark(client, inb, fallbackHost, globalDNS, hosts, RemarkSettings{
		Model:  DefaultRemarkModel,
		Preset: DefaultRemarkPreset,
	})
}

func buildClientExportsWithHostsAndRemark(client *models.Client, inb *models.Inbound, fallbackHost, globalDNS string, hosts []models.InboundHost, remarkSettings RemarkSettings) ([]exportedConfigItem, string, string) {
	if len(hosts) == 0 {
		remark := FormatConfigRemark(remarkSettings, inb, client, nil)
		items, pURI, qPayload := buildClientExportForTarget(client, inb, fallbackHost, inb.ListenPort, remark, globalDNS, nil)
		for idx := range items {
			if remark != "" {
				if inb.Protocol == "wireguard" || inb.Protocol == "amneziawg" {
					items[idx].Label = remark + " (" + items[idx].Label + ")"
				} else {
					items[idx].Label = remark
				}
			}
		}
		return items, pURI, qPayload
	}

	allItems := make([]exportedConfigItem, 0, len(hosts))
	for i := range hosts {
		h := hosts[i]
		targetAddr := strings.TrimSpace(h.Address)
		if targetAddr == "" {
			targetAddr = fallbackHost
		}
		targetPort := h.Port
		if targetPort <= 0 {
			targetPort = inb.ListenPort
		}
		remark := FormatConfigRemark(remarkSettings, inb, client, &h)
		if !strings.Contains(strings.ToLower(remarkSettings.Model), "o") && strings.TrimSpace(h.Remark) != "" {
			remark = interpolateHostRemark(h.Remark, client, inb)
		}
		hostItems, _, _ := buildClientExportForTarget(client, inb, targetAddr, targetPort, remark, globalDNS, &h)
		for idx := range hostItems {
			hostItems[idx].HostID = h.ID
			hostItems[idx].Address = targetAddr
			hostItems[idx].Port = targetPort
			if remark != "" {
				if inb.Protocol == "wireguard" || inb.Protocol == "amneziawg" {
					hostItems[idx].Label = remark + " (" + hostItems[idx].Label + ")"
				} else {
					hostItems[idx].Label = remark
				}
			} else if len(hosts) > 1 {
				hostItems[idx].Label = fmt.Sprintf("%s (%s:%d)", hostItems[idx].Label, targetAddr, targetPort)
			}
		}
		allItems = append(allItems, hostItems...)
	}

	primary := ""
	qr := ""
	if len(allItems) > 0 {
		if allItems[0].ShareURI != "" {
			primary = allItems[0].ShareURI
			qr = allItems[0].ShareURI
		} else {
			primary = allItems[0].Content
			qr = allItems[0].Content
		}
	}
	return allItems, primary, qr
}

func interpolateHostRemark(template string, client *models.Client, inb *models.Inbound) string {
	t := strings.TrimSpace(template)
	if t == "" {
		return client.EmailOrName
	}
	replacer := strings.NewReplacer(
		"{email}", client.EmailOrName,
		"{tag}", inb.Tag,
		"{node}", inb.NodeName,
	)
	out := strings.TrimSpace(replacer.Replace(t))
	if out == "" {
		return client.EmailOrName
	}
	return out
}

func buildClientExportForTarget(client *models.Client, inb *models.Inbound, host string, port int, remark string, globalDNS string, hostCfg *models.InboundHost) ([]exportedConfigItem, string, string) {
	items := make([]exportedConfigItem, 0)
	if remark == "" {
		remark = client.EmailOrName
	}
	if port <= 0 {
		port = inb.ListenPort
	}

	switch inb.Protocol {
	case "wireguard", "amneziawg":
		var settings wg.InboundSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc wg.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)

		dns := settings.DNS
		if dns == "" {
			dns = globalDNS
		}
		mtu := settings.MTU
		if mtu <= 0 {
			mtu = 1420
		}
		var peers []wg.PeerKeypair
		if cc.PrivateKey != "" && cc.AssignedIP != "" {
			peers = []wg.PeerKeypair{{
				DeviceName:   "device-1",
				PrivateKey:   cc.PrivateKey,
				PublicKey:    cc.PublicKey,
				PresharedKey: cc.PresharedKey,
				AssignedIP:   cc.AssignedIP,
			}}
		} else if len(cc.Peers) > 0 {
			peers = []wg.PeerKeypair{cc.Peers[0]}
		}
		for _, p := range peers {
			var b strings.Builder
			b.WriteString("[Interface]\n")
			b.WriteString("PrivateKey = " + p.PrivateKey + "\n")
			b.WriteString("Address = " + p.AssignedIP + "\n")
			b.WriteString("DNS = " + dns + "\n")
			b.WriteString(fmt.Sprintf("MTU = %d\n", mtu))
			if settings.Amnezia != nil {
				am := settings.Amnezia
				b.WriteString(fmt.Sprintf("Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
					am.Jc, am.Jmin, am.Jmax, am.S1, am.S2, am.H1, am.H2, am.H3, am.H4))
			}
			b.WriteString("\n[Peer]\n")
			b.WriteString("PublicKey = " + settings.PublicKey + "\n")
			if p.PresharedKey != "" {
				b.WriteString("PresharedKey = " + p.PresharedKey + "\n")
			}
			b.WriteString(fmt.Sprintf("Endpoint = %s:%d\n", host, port))
			b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
			b.WriteString("PersistentKeepalive = 25\n")

			confText := b.String()
			items = append(items, exportedConfigItem{
				Label:    p.DeviceName,
				Address:  host,
				Port:     port,
				Filename: wgconf.Filename(remark+"-"+p.DeviceName, strconv.FormatInt(client.ID, 10)),
				Content:  confText,
			})
		}
		primary := ""
		if len(items) > 0 {
			primary = items[0].Content
		}
		return items, primary, primary

	case "vless":
		settings, _ := xray.ParseInboundSettings([]byte(inb.SettingsJSON))
		var cc xray.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)

		q := url.Values{}
		enc := settings.Decryption
		if enc == "" {
			enc = "none"
		}
		q.Set("encryption", enc)
		applyXrayStreamQuery(q, settings.Stream)
		applyHostOverridesToXrayQuery(q, settings.Stream, hostCfg)
		effectiveSec := q.Get("security")
		flow := xray.EffectiveFlowWithSecurity("vless", settings.Stream.Network, effectiveSec, settings.Flow)
		if flow != "" {
			q.Set("flow", flow)
		} else {
			q.Del("flow")
		}
		uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", cc.UUID, formatHostForURI(host), port, q.Encode(), url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "VLESS", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "vmess":
		settings, _ := xray.ParseInboundSettings([]byte(inb.SettingsJSON))
		var cc xray.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)

		netType := settings.Stream.Network
		if netType == "" || netType == "raw" {
			netType = "tcp"
		}
		path, hostHdr := extractTransportPathHost(settings.Stream)
		sni := settings.Stream.TLS.ServerName
		if settings.Stream.Security == "reality" && len(settings.Stream.Reality.ServerNames) > 0 {
			sni = settings.Stream.Reality.ServerNames[0]
		}
		tlsMode := settings.Stream.Security
		fp := settings.Stream.TLS.Fingerprint
		if tlsMode == "reality" {
			fp = firstNonEmpty(settings.Stream.Reality.Fingerprint, "chrome")
		}
		alpn := strings.Join(settings.Stream.TLS.ALPN, ",")
		if hostCfg != nil {
			if hostCfg.Path != "" {
				path = hostCfg.Path
			}
			if hostCfg.HTTPHost != "" {
				hostHdr = hostCfg.HTTPHost
			}
			switch hostCfg.Security {
			case "tls":
				tlsMode = "tls"
			case "none":
				tlsMode = ""
			}
			if hostCfg.SNI != "" {
				sni = hostCfg.SNI
			}
			if hostCfg.Fingerprint != "" {
				fp = hostCfg.Fingerprint
			}
			if len(hostCfg.ALPN) > 0 {
				alpn = strings.Join(hostCfg.ALPN, ",")
			}
		}
		vmObj := map[string]any{
			"v":    "2",
			"ps":   remark,
			"add":  host,
			"port": strconv.Itoa(port),
			"id":   cc.UUID,
			"aid":  "0",
			"net":  netType,
			"type": "none",
			"host": hostHdr,
			"path": path,
			"tls":  tlsMode,
			"sni":  sni,
		}
		if fp != "" {
			vmObj["fp"] = fp
		}
		if alpn != "" {
			vmObj["alpn"] = alpn
		}
		raw, _ := json.Marshal(vmObj)
		uri := "vmess://" + base64.StdEncoding.EncodeToString(raw)
		items = append(items, exportedConfigItem{Label: "VMess", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "trojan":
		settings, _ := xray.ParseInboundSettings([]byte(inb.SettingsJSON))
		var cc xray.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)

		q := url.Values{}
		applyXrayStreamQuery(q, settings.Stream)
		applyHostOverridesToXrayQuery(q, settings.Stream, hostCfg)
		uri := fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.QueryEscape(cc.Password), formatHostForURI(host), port, q.Encode(), url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "Trojan", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "shadowsocks":
		var settings xray.InboundSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc xray.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		method := firstNonEmpty(settings.SSMethod, "2022-blake3-aes-128-gcm")
		secretPart := cc.Password
		if strings.HasPrefix(method, "2022-blake3-") && settings.SSPassword != "" {
			secretPart = settings.SSPassword + ":" + cc.Password
		}
		userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + secretPart))
		uri := fmt.Sprintf("ss://%s@%s:%d#%s", userInfo, formatHostForURI(host), port, url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "Shadowsocks", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "hysteria2":
		var settings xray.InboundSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc xray.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)

		q := url.Values{}
		sni := settings.Stream.TLS.ServerName
		allowInsecure := settings.Stream.TLS.AllowInsecure
		if hostCfg != nil {
			if hostCfg.SNI != "" {
				sni = hostCfg.SNI
			}
			if hostCfg.AllowInsecure {
				allowInsecure = true
			}
			if hostCfg.PinnedCertSHA256 != "" {
				q.Set("pinSHA256", hostCfg.PinnedCertSHA256)
			}
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		if allowInsecure {
			q.Set("insecure", "1")
		}
		if settings.HysteriaObfs == "salamander" && settings.HysteriaObfsPassword != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", settings.HysteriaObfsPassword)
		}
		if settings.HysteriaPortHopping != "" {
			q.Set("mport", settings.HysteriaPortHopping)
		}
		uri := fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.QueryEscape(cc.Password), formatHostForURI(host), port, q.Encode(), url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "Hysteria2", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "socks5":
		var cc classicvpn.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		authB64 := base64.StdEncoding.EncodeToString([]byte(cc.Username + ":" + cc.Password))
		uri := fmt.Sprintf("socks://%s@%s:%d#%s", authB64, formatHostForURI(host), port, url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "SOCKS5", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "http":
		var cc classicvpn.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		uri := fmt.Sprintf("http://%s:%s@%s:%d#%s", url.QueryEscape(cc.Username), url.QueryEscape(cc.Password), formatHostForURI(host), port, url.PathEscape(remark))
		items = append(items, exportedConfigItem{Label: "HTTP", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: uri, ShareURI: uri})
		return items, uri, uri

	case "dokodemo":
		endpoint := fmt.Sprintf("%s:%d", host, port)
		items = append(items, exportedConfigItem{Label: "Tunnel", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".txt", Content: endpoint})
		return items, endpoint, endpoint

	case "mtproto":
		var settings mtproto.InboundSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc mtproto.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		secret := strings.ToLower(strings.TrimSpace(firstNonEmpty(settings.Secret, cc.Secret)))
		if secret == "" && strings.TrimSpace(settings.BareSecret) != "" {
			if built, bErr := mtproto.BuildFakeTLSSecret(settings.BareSecret, firstNonEmpty(settings.FakeTLSDomain, settings.DecoyDomain, "cloudflare.com")); bErr == nil {
				secret = built
			}
		}
		serverHost := host
		if hostCfg == nil {
			serverHost = firstNonEmpty(settings.PublicIPv4, host)
		}
		tgURI, tmeURL := mtproto.BuildTelegramLinks(serverHost, port, secret)
		items = append(items,
			exportedConfigItem{Label: "MTProto (Telegram App)", Address: serverHost, Port: port, Filename: sanitizeFilename(remark) + "-mtproto.txt", Content: tgURI, ShareURI: tgURI},
			exportedConfigItem{Label: "MTProto (t.me Link)", Address: serverHost, Port: port, Filename: sanitizeFilename(remark) + "-tme.txt", Content: tmeURL, ShareURI: tmeURL},
		)
		return items, tgURI, tgURI

	case "openvpn":
		var settings classicvpn.OpenVPNSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc classicvpn.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		ovpn := classicvpn.BuildOpenVPNClientProfile(host, port, settings, cc)
		items = append(items, exportedConfigItem{Label: "OpenVPN (.ovpn)", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".ovpn", Content: ovpn})
		return items, ovpn, ovpn

	case "ikev2":
		var settings classicvpn.IKEv2Settings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc classicvpn.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		summary := fmt.Sprintf("Protocol: IKEv2 (EAP-MSCHAPv2)\nServer: %s\nRemote ID: %s\nUsername: %s\nPassword: %s\n",
			host, firstNonEmpty(settings.ServerID, host), cc.Username, cc.Password)
		mobileCfg := classicvpn.BuildIKEv2MobileConfig(host, settings, cc)
		items = append(items,
			exportedConfigItem{Label: "Credentials", Address: host, Port: port, Filename: sanitizeFilename(remark) + "-ikev2.txt", Content: summary},
			exportedConfigItem{Label: "Apple .mobileconfig", Address: host, Port: port, Filename: sanitizeFilename(remark) + ".mobileconfig", Content: mobileCfg},
		)
		return items, summary, summary

	case "l2tp_ipsec":
		var settings classicvpn.L2TPSettings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &settings)
		var cc classicvpn.ClientConfig
		_ = json.Unmarshal([]byte(client.ConfigJSON), &cc)
		summary := fmt.Sprintf("Protocol: L2TP/IPsec\nServer: %s\nIPsec PSK: %s\nUsername: %s\nPassword: %s\n",
			host, settings.PSK, cc.Username, cc.Password)
		items = append(items, exportedConfigItem{Label: "L2TP/IPsec", Address: host, Port: port, Filename: sanitizeFilename(remark) + "-l2tp.txt", Content: summary})
		return items, summary, summary
	}

	return items, "", ""
}

func applyHostOverridesToXrayQuery(q url.Values, s xray.StreamSettings, h *models.InboundHost) {
	if h == nil {
		return
	}
	netType := strings.ToLower(strings.TrimSpace(s.Network))
	if h.Path != "" {
		if netType == "grpc" {
			q.Set("serviceName", h.Path)
		} else {
			q.Set("path", h.Path)
		}
	}
	if h.HTTPHost != "" {
		if netType == "grpc" {
			q.Set("authority", h.HTTPHost)
		} else {
			q.Set("host", h.HTTPHost)
		}
	}
	if h.XHTTPExtraJSON != "" && netType == "xhttp" {
		q.Set("extra", h.XHTTPExtraJSON)
	}

	switch h.Security {
	case "none":
		q.Set("security", "none")
		q.Del("sni")
		q.Del("alpn")
		q.Del("fp")
		q.Del("pbk")
		q.Del("sid")
		q.Del("spx")
		q.Del("allowInsecure")
		q.Del("pcs")
		q.Del("ech")
		return
	case "tls":
		q.Set("security", "tls")
		q.Del("pbk")
		q.Del("sid")
		q.Del("spx")
	}

	if h.SNI != "" {
		q.Set("sni", h.SNI)
	}
	if h.Fingerprint != "" {
		q.Set("fp", h.Fingerprint)
	}
	if len(h.ALPN) > 0 {
		q.Set("alpn", strings.Join(h.ALPN, ","))
	}
	if h.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	if h.PinnedCertSHA256 != "" {
		q.Set("pcs", h.PinnedCertSHA256)
	}
	if h.ECHConfigList != "" {
		q.Set("ech", h.ECHConfigList)
	}
}

func formatHostForURI(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func applyXrayStreamQuery(q url.Values, s xray.StreamSettings) {
	netType := strings.ToLower(strings.TrimSpace(s.Network))
	if netType == "" || netType == "raw" {
		q.Set("type", "tcp")
	} else {
		q.Set("type", netType)
	}

	sec := strings.ToLower(strings.TrimSpace(s.Security))
	if sec == "" {
		sec = "none"
	}
	q.Set("security", sec)

	switch netType {
	case "", "raw", "tcp":
		if s.Raw.HeaderType == "http" {
			q.Set("headerType", "http")
			if s.Raw.HTTPPath != "" {
				q.Set("path", s.Raw.HTTPPath)
			}
			if s.Raw.HTTPHost != "" {
				q.Set("host", s.Raw.HTTPHost)
			}
		}
	case "xhttp":
		if s.XHTTP.Path != "" {
			q.Set("path", s.XHTTP.Path)
		}
		if s.XHTTP.Host != "" {
			q.Set("host", s.XHTTP.Host)
		}
		if s.XHTTP.Mode != "" {
			q.Set("mode", s.XHTTP.Mode)
		}
	case "ws":
		if s.WS.Path != "" {
			q.Set("path", s.WS.Path)
		}
		if s.WS.Host != "" {
			q.Set("host", s.WS.Host)
		}
	case "grpc":
		if s.GRPC.ServiceName != "" {
			q.Set("serviceName", s.GRPC.ServiceName)
		}
		if s.GRPC.Authority != "" {
			q.Set("authority", s.GRPC.Authority)
		}
		if s.GRPC.MultiMode {
			q.Set("mode", "multi")
		}
	case "httpupgrade":
		if s.HTTPUpgrade.Path != "" {
			q.Set("path", s.HTTPUpgrade.Path)
		}
		if s.HTTPUpgrade.Host != "" {
			q.Set("host", s.HTTPUpgrade.Host)
		}
	case "kcp":
		if s.KCP.HeaderType != "" {
			q.Set("headerType", s.KCP.HeaderType)
		}
		if s.KCP.Seed != "" {
			q.Set("seed", s.KCP.Seed)
		}
	}

	switch sec {
	case "tls":
		if s.TLS.ServerName != "" {
			q.Set("sni", s.TLS.ServerName)
		}
		if len(s.TLS.ALPN) > 0 {
			q.Set("alpn", strings.Join(s.TLS.ALPN, ","))
		}
		if s.TLS.Fingerprint != "" {
			q.Set("fp", s.TLS.Fingerprint)
		}
		if s.TLS.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
	case "reality":
		sni := ""
		if len(s.Reality.ServerNames) > 0 && strings.TrimSpace(s.Reality.ServerNames[0]) != "" {
			sni = strings.TrimSpace(s.Reality.ServerNames[0])
		} else if s.Reality.Dest != "" {
			hostOnly, _, _ := strings.Cut(strings.TrimSpace(s.Reality.Dest), ":")
			sni = hostOnly
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		pbk := strings.TrimSpace(s.Reality.PublicKey)
		if pbk == "" && strings.TrimSpace(s.Reality.PrivateKey) != "" {
			if derived, err := xray.DeriveRealityPublicKey(s.Reality.PrivateKey); err == nil {
				pbk = derived
			}
		}
		if pbk != "" {
			q.Set("pbk", pbk)
		}
		if len(s.Reality.ShortIds) > 0 && strings.TrimSpace(s.Reality.ShortIds[0]) != "" {
			q.Set("sid", strings.TrimSpace(s.Reality.ShortIds[0]))
		}
		spx := strings.TrimSpace(s.Reality.SpiderX)
		if spx == "" {
			spx = "/"
		}
		q.Set("spx", spx)
		q.Set("fp", firstNonEmpty(s.Reality.Fingerprint, "chrome"))
	}
}

func extractTransportPathHost(s xray.StreamSettings) (string, string) {
	switch strings.ToLower(strings.TrimSpace(s.Network)) {
	case "ws":
		return s.WS.Path, s.WS.Host
	case "xhttp":
		return s.XHTTP.Path, s.XHTTP.Host
	case "httpupgrade":
		return s.HTTPUpgrade.Path, s.HTTPUpgrade.Host
	case "grpc":
		return s.GRPC.ServiceName, s.GRPC.Authority
	default:
		return s.Raw.HTTPPath, s.Raw.HTTPHost
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		return "client"
	}
	return res
}
