package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/csvsec"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
)

type flexibleInt64List []int64

func (f *flexibleInt64List) UnmarshalJSON(data []byte) error {
	var rawList []json.RawMessage
	if err := json.Unmarshal(data, &rawList); err != nil {
		return err
	}
	if len(rawList) > 10000 {
		return errors.New("id list is too large")
	}
	out := make([]int64, 0, len(rawList))
	seen := make(map[int64]bool, len(rawList))
	for _, raw := range rawList {
		trimmed := strings.TrimSpace(string(raw))
		var v int64
		if strings.HasPrefix(trimmed, "\"") {
			var text string
			if err := json.Unmarshal(raw, &text); err != nil {
				return errors.New("invalid id")
			}
			parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
			if err != nil {
				return fmt.Errorf("invalid id %q", text)
			}
			v = parsed
		} else {
			parsed, err := strconv.ParseInt(trimmed, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid id %s", trimmed)
			}
			v = parsed
		}
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	*f = out
	return nil
}

type clientGroupRequest struct {
	Name              string            `json:"name"`
	Color             string            `json:"color"`
	Description       string            `json:"description"`
	DefaultInboundIDs flexibleInt64List `json:"default_inbound_ids"`
}

func (s *Server) validateGroupDefaultInbounds(ctx context.Context, admin *models.Admin, ids []int64) error {
	for _, id := range ids {
		inb, err := s.store.GetInboundByID(ctx, id)
		if err != nil {
			return fmt.Errorf("default inbound %d not found", id)
		}
		if !canAccessInbound(admin, inb) {
			return fmt.Errorf("default inbound %d is outside your allowed scope", id)
		}
	}
	return nil
}

func (s *Server) loadAccessibleClientGroup(ctx context.Context, admin *models.Admin, id int64) (*models.ClientGroup, int, error) {
	group, err := s.store.GetClientGroupByID(ctx, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, http.StatusNotFound, errors.New("group not found")
		}
		return nil, http.StatusInternalServerError, errors.New("failed to load group")
	}
	if !canAccessClientGroup(admin, group) {
		return nil, http.StatusNotFound, errors.New("group not found")
	}
	return group, 0, nil
}

func (s *Server) handleListClientGroups(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || !isKnownRole(admin) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	groups, err := s.store.ListClientGroupsForAdmin(r.Context(), admin.ID, admin.Role == models.RoleSuperAdmin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list client groups")
		return
	}
	if groups == nil {
		groups = []models.ClientGroup{}
	}
	page, ok := paginateList(w, r, groups)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": page})
}

func (s *Server) handleCreateClientGroup(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || !isKnownRole(admin) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req clientGroupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client group payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "group name is required (max 64 chars)")
		return
	}
	if err := s.validateGroupDefaultInbounds(r.Context(), admin, []int64(req.DefaultInboundIDs)); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	color := strings.TrimSpace(req.Color)
	if color == "" {
		color = "#10b981"
	}
	var ownerID *int64
	if admin.Role != models.RoleSuperAdmin {
		v := admin.ID
		ownerID = &v
	}
	id, err := s.store.CreateClientGroup(r.Context(), &models.ClientGroup{
		AdminID:           ownerID,
		Name:              req.Name,
		Color:             color,
		Description:       strings.TrimSpace(req.Description),
		DefaultInboundIDs: []int64(req.DefaultInboundIDs),
	})
	if err != nil {
		writeError(w, http.StatusConflict, "failed to create client group: "+err.Error())
		return
	}
	created, err := s.store.GetClientGroupByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load created group")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"group": created})
}

func (s *Server) handleUpdateClientGroup(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || !isKnownRole(admin) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	existing, status, loadErr := s.loadAccessibleClientGroup(r.Context(), admin, id)
	if loadErr != nil {
		writeError(w, status, loadErr.Error())
		return
	}
	var req clientGroupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client group payload")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		existing.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.Color) != "" {
		existing.Color = strings.TrimSpace(req.Color)
	}
	existing.Description = strings.TrimSpace(req.Description)
	if req.DefaultInboundIDs != nil {
		existing.DefaultInboundIDs = []int64(req.DefaultInboundIDs)
	}
	if err := s.validateGroupDefaultInbounds(r.Context(), admin, existing.DefaultInboundIDs); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := s.store.UpdateClientGroup(r.Context(), existing); err != nil {
		writeError(w, http.StatusConflict, "failed to update group: "+err.Error())
		return
	}
	updated, err := s.store.GetClientGroupByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload group")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": updated})
}

func (s *Server) handleDeleteClientGroup(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || !isKnownRole(admin) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	if _, status, loadErr := s.loadAccessibleClientGroup(r.Context(), admin, id); loadErr != nil {
		writeError(w, status, loadErr.Error())
		return
	}
	if err := s.store.DeleteClientGroup(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		if errors.Is(err, database.ErrGroupHasClients) {
			writeError(w, http.StatusConflict, "client group still has active clients; move or delete them first")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete group")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

type bulkClientActionRequest struct {
	Action        string            `json:"action"`
	ClientIDs     flexibleInt64List `json:"client_ids"`
	GroupID       int64             `json:"group_id"`
	InboundIDs    flexibleInt64List `json:"inbound_ids"`
	Days          int               `json:"days"`
	Hours         int               `json:"hours"`
	TrafficGB     float64           `json:"traffic_gb"`
	TrafficMB     float64           `json:"traffic_mb"`
	TrafficBytes  int64             `json:"traffic_bytes"`
	TargetGroupID *int64            `json:"target_group_id"`
}

type bulkCreateClientsRequest struct {
	Prefix            string            `json:"prefix"`
	Count             int               `json:"count"`
	StartNumber       int               `json:"start_number"`
	ZeroPad           int               `json:"zero_pad"`
	RandomSuffix      bool              `json:"random_suffix"`
	InboundID         int64             `json:"inbound_id"`
	InboundIDs        flexibleInt64List `json:"inbound_ids"`
	GroupID           *int64            `json:"group_id"`
	Note              string            `json:"note"`
	TrafficLimitBytes int64             `json:"traffic_limit_bytes"`
	TrafficLimitGB    float64           `json:"traffic_limit_gb"`
	ExpiryMode        string            `json:"expiry_mode"`
	ExpiryDays        int               `json:"expiry_days"`
	ExpiryTime        string            `json:"expiry_time"`
	OnHold            bool              `json:"on_hold"`
	OnHoldDurationSec int64             `json:"on_hold_duration_sec"`
	MaxDevices        int               `json:"max_devices"`
	Enabled           *bool             `json:"enabled"`
}

type bulkCreatedClientItem struct {
	ID                int64   `json:"id"`
	EmailOrName       string  `json:"email_or_name"`
	SubToken          string  `json:"sub_token"`
	SubURL            string  `json:"sub_url"`
	TrafficLimitBytes int64   `json:"traffic_limit_bytes"`
	ExpiryTime        *string `json:"expiry_time"`
	OnHold            bool    `json:"on_hold"`
	Enabled           bool    `json:"enabled"`
}

func (s *Server) handleBulkCreateClients(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !admin.Permissions.CanCreateClient {
		writeError(w, http.StatusForbidden, "permission denied: cannot create clients")
		return
	}

	var req bulkCreateClientsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bulk create payload")
		return
	}
	if req.Count < 1 || req.Count > 200 {
		writeError(w, http.StatusBadRequest, "count must be between 1 and 200")
		return
	}

	prefix := strings.TrimSpace(stripControlChars(req.Prefix))
	if prefix == "" {
		if req.RandomSuffix {
			prefix = "user-"
		} else {
			writeError(w, http.StatusBadRequest, "prefix is required")
			return
		}
	}
	if len(prefix) > 48 {
		writeError(w, http.StatusBadRequest, "prefix must be 48 characters or fewer")
		return
	}
	if req.StartNumber < 0 || req.StartNumber > 1000000000 {
		writeError(w, http.StatusBadRequest, "start_number is out of range")
		return
	}
	if len(req.Note) > 1024 {
		writeError(w, http.StatusBadRequest, "note must be 1024 characters or fewer")
		return
	}
	if len(req.InboundIDs) > 100 {
		writeError(w, http.StatusBadRequest, "inbound_ids must contain at most 100 inbounds")
		return
	}
	if req.ExpiryDays < 0 || req.ExpiryDays > 36500 || req.OnHoldDurationSec < 0 || req.OnHoldDurationSec > 3153600000 {
		writeError(w, http.StatusBadRequest, "expiry is out of range")
		return
	}
	if math.IsNaN(req.TrafficLimitGB) || math.IsInf(req.TrafficLimitGB, 0) || req.TrafficLimitGB < 0 || req.TrafficLimitGB > 1048576 {
		writeError(w, http.StatusBadRequest, "traffic_limit_gb is out of range")
		return
	}
	startNum := req.StartNumber
	if startNum <= 0 {
		startNum = 1
	}
	zeroPad := req.ZeroPad
	if zeroPad < 0 {
		zeroPad = 0
	}
	if zeroPad > 6 {
		zeroPad = 6
	}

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
	if len(targetInboundIDs) == 0 {
		writeError(w, http.StatusBadRequest, "at least one inbound_id (or inbound_ids) is required")
		return
	}

	ctx := r.Context()
	inboundsList := make([]*models.Inbound, 0, len(targetInboundIDs))
	for _, inbID := range targetInboundIDs {
		inb, err := s.store.GetInboundByID(ctx, inbID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, fmt.Sprintf("inbound %d not found", inbID))
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to load inbound")
			return
		}
		if admin.Role != models.RoleSuperAdmin {
			if err := s.checkResellerCanCreateClient(r, admin, inb); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		inboundsList = append(inboundsList, inb)
	}

	var groupID *int64
	if req.GroupID != nil && *req.GroupID > 0 {
		if _, status, loadErr := s.loadAccessibleClientGroup(ctx, admin, *req.GroupID); loadErr != nil {
			writeError(w, status, "client group not found")
			return
		}
		v := *req.GroupID
		groupID = &v
	}

	trafficLimit := req.TrafficLimitBytes
	if trafficLimit < 0 {
		writeError(w, http.StatusBadRequest, "traffic limit cannot be negative")
		return
	}
	if trafficLimit == 0 && req.TrafficLimitGB > 0 {
		trafficLimit = int64(math.Round(req.TrafficLimitGB * 1024 * 1024 * 1024))
	}
	if trafficLimit < 0 || req.OnHoldDurationSec < 0 || req.ExpiryDays < 0 {
		writeError(w, http.StatusBadRequest, "traffic limit and expiry cannot be negative")
		return
	}

	maxDevices := req.MaxDevices
	if maxDevices <= 0 {
		maxDevices = 1
	}
	if maxDevices > 10 {
		maxDevices = 10
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	var expiryTime *time.Time
	onHold := req.OnHold
	onHoldSec := req.OnHoldDurationSec
	expiryMode := strings.ToLower(strings.TrimSpace(req.ExpiryMode))
	switch expiryMode {
	case "never":
		onHold = false
		onHoldSec = 0
		expiryTime = nil
	case "on_hold":
		onHold = true
		if onHoldSec <= 0 && req.ExpiryDays > 0 {
			onHoldSec = int64(req.ExpiryDays) * 86400
		}
		if onHoldSec <= 0 {
			onHoldSec = 30 * 86400
		}
		expiryTime = nil
	case "days":
		onHold = false
		onHoldSec = 0
		if req.ExpiryDays > 0 {
			exp := time.Now().UTC().Add(time.Duration(req.ExpiryDays) * 24 * time.Hour)
			expiryTime = &exp
		}
	default:
		if !onHold && strings.TrimSpace(req.ExpiryTime) != "" {
			t, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime))
			if parseErr != nil {
				writeError(w, http.StatusBadRequest, "expiry_time must be RFC3339 format")
				return
			}
			utc := t.UTC()
			expiryTime = &utc
		} else if !onHold && req.ExpiryDays > 0 {
			exp := time.Now().UTC().Add(time.Duration(req.ExpiryDays) * 24 * time.Hour)
			expiryTime = &exp
		}
	}

	if admin.Role != models.RoleSuperAdmin {
		if err := checkResellerClientExpiry(admin, expiryTime, onHold, onHoldSec, nil); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	existingPerInbound := make([][]models.Client, len(inboundsList))
	for idx, inb := range inboundsList {
		existingJoin, listErr := s.store.ListClientInboundsByInbound(ctx, inb.ID)
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to load existing clients")
			return
		}
		cur := make([]models.Client, 0, len(existingJoin)+req.Count)
		for _, ci := range existingJoin {
			cur = append(cur, models.Client{ConfigJSON: ci.ConfigJSON})
		}
		existingPerInbound[idx] = cur
	}

	primaryInb := inboundsList[0]
	batch := make([]*models.Client, req.Count)
	extraConfigs := make([][]string, req.Count)
	note := strings.TrimSpace(req.Note)

	for i := 0; i < req.Count; i++ {
		var username string
		if req.RandomSuffix {
			rnd, err := crypto.RandomTokenHex(3)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to generate random suffix")
				return
			}
			username = prefix + rnd
		} else {
			num := startNum + i
			if zeroPad > 0 {
				username = fmt.Sprintf("%s%0*d", prefix, zeroPad, num)
			} else {
				username = fmt.Sprintf("%s%d", prefix, num)
			}
		}

		subToken, err := crypto.RandomTokenHex(16)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate subscription token")
			return
		}

		perCfg := make([]string, len(inboundsList))
		for idx, inb := range inboundsList {
			cfgJSON, err := generateClientConfigJSON(inb, username, maxDevices, existingPerInbound[idx])
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to generate client credentials: "+err.Error())
				return
			}
			perCfg[idx] = cfgJSON
			existingPerInbound[idx] = append(existingPerInbound[idx], models.Client{ConfigJSON: cfgJSON})
		}
		extraConfigs[i] = perCfg

		var expCopy *time.Time
		if expiryTime != nil {
			t := *expiryTime
			expCopy = &t
		}
		batch[i] = &models.Client{
			AdminID:           admin.ID,
			InboundID:         primaryInb.ID,
			GroupID:           groupID,
			Note:              note,
			EmailOrName:       username,
			SubToken:          subToken,
			ConfigJSON:        perCfg[0],
			TrafficLimitBytes: trafficLimit,
			ExpiryTime:        expCopy,
			OnHold:            onHold,
			OnHoldDurationSec: onHoldSec,
			MaxDevices:        maxDevices,
			Enabled:           enabled,
		}
	}

	ids, err := s.store.CreateClientsBulkWithQuotaCheck(ctx, admin.ID, admin.Role != models.RoleSuperAdmin, batch)
	if err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to bulk create clients: "+err.Error())
		return
	}

	nodesToSync := map[int64]bool{primaryInb.NodeID: true}
	for i, cid := range ids {
		for idx := 1; idx < len(inboundsList); idx++ {
			inb := inboundsList[idx]
			if _, upErr := s.store.UpsertClientInbound(ctx, &models.ClientInbound{
				ClientID:   cid,
				InboundID:  inb.ID,
				ConfigJSON: extraConfigs[i][idx],
				Enabled:    enabled,
			}); upErr != nil {
				for _, createdID := range ids {
					_ = s.store.SoftDeleteClient(ctx, createdID)
				}
				for _, syncInbound := range inboundsList {
					nodesToSync[syncInbound.NodeID] = true
				}
				s.syncNodeSet(ctx, nodesToSync)
				writeError(w, http.StatusInternalServerError, "failed to attach all requested inbounds")
				return
			}
			nodesToSync[inb.NodeID] = true
		}
	}

	s.syncNodeSet(ctx, nodesToSync)

	subBase := subserver.BaseURL(ctx, s.store, s.cfg)
	createdItems := make([]bulkCreatedClientItem, len(ids))
	txtLines := make([]string, len(ids))
	var csvBuf bytes.Buffer
	csvWriter := csv.NewWriter(&csvBuf)
	_ = csvWriter.Write([]string{"username", "sub_url", "traffic_limit_bytes", "expiry_time", "status"})

	for i, cid := range ids {
		cl := batch[i]
		subURL := subBase + "/sub/" + url.PathEscape(cl.SubToken)
		var expStr *string
		expCell := "never"
		if cl.OnHold {
			expCell = fmt.Sprintf("on_hold:%dd", cl.OnHoldDurationSec/86400)
		} else if cl.ExpiryTime != nil {
			formatted := cl.ExpiryTime.UTC().Format(time.RFC3339)
			expStr = &formatted
			expCell = formatted
		}
		statusCell := "active"
		if !cl.Enabled {
			statusCell = "disabled"
		} else if cl.OnHold {
			statusCell = "on_hold"
		}
		createdItems[i] = bulkCreatedClientItem{
			ID:                cid,
			EmailOrName:       cl.EmailOrName,
			SubToken:          cl.SubToken,
			SubURL:            subURL,
			TrafficLimitBytes: cl.TrafficLimitBytes,
			ExpiryTime:        expStr,
			OnHold:            cl.OnHold,
			Enabled:           cl.Enabled,
		}
		txtLines[i] = subURL
		_ = csvWriter.Write([]string{
			csvsec.SanitizeCSVCell(cl.EmailOrName),
			csvsec.SanitizeCSVCell(subURL),
			csvsec.SanitizeCSVCell(strconv.FormatInt(cl.TrafficLimitBytes, 10)),
			csvsec.SanitizeCSVCell(expCell),
			csvsec.SanitizeCSVCell(statusCell),
		})
	}
	csvWriter.Flush()

	if s.events != nil {
		s.events.Publish(events.Event{
			Type:    events.ClientCreated,
			Key:     fmt.Sprintf("bulk-clients-%d-%d", admin.ID, time.Now().UTC().UnixNano()),
			Title:   "Bulk clients created",
			Message: fmt.Sprintf("Created %d clients with prefix %s", len(createdItems), prefix),
			Data:    map[string]any{"count": len(createdItems), "admin_id": admin.ID, "inbound_ids": targetInboundIDs},
		})
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"count":   len(createdItems),
		"clients": createdItems,
		"txt":     strings.Join(txtLines, "\n"),
		"csv":     csvBuf.String(),
	})
}

func (s *Server) handleBulkClientAction(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req bulkClientActionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bulk action payload")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		writeError(w, http.StatusBadRequest, "action is required")
		return
	}
	if action == "delete" {
		if admin.Role != models.RoleSuperAdmin && !admin.Permissions.CanDeleteClient {
			writeError(w, http.StatusForbidden, "permission denied: cannot delete clients")
			return
		}
	} else {
		if admin.Role != models.RoleSuperAdmin && !admin.Permissions.CanEditClient {
			writeError(w, http.StatusForbidden, "permission denied: cannot edit clients")
			return
		}
	}

	ctx := r.Context()
	targets := make([]models.Client, 0)
	if len(req.ClientIDs) > 0 {
		for _, cid := range req.ClientIDs {
			cl, err := s.store.GetClientByID(ctx, cid)
			if err != nil {
				continue
			}
			if admin.Role != models.RoleSuperAdmin && !s.canAccessClient(ctx, admin, cl) {
				continue
			}
			targets = append(targets, *cl)
		}
	} else if req.GroupID > 0 {
		if _, status, loadErr := s.loadAccessibleClientGroup(ctx, admin, req.GroupID); loadErr != nil {
			writeError(w, status, "client group not found")
			return
		}
		filter := database.ClientFilter{GroupID: req.GroupID}
		if admin.Role != models.RoleSuperAdmin {
			filter.AdminID = admin.ID
		}
		list, err := s.store.ListClients(ctx, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load group clients")
			return
		}
		if admin.Role != models.RoleSuperAdmin {
			for i := range list {
				if s.canAccessClient(ctx, admin, &list[i]) {
					targets = append(targets, list[i])
				}
			}
		} else {
			targets = list
		}
	}

	if len(targets) == 0 {
		writeError(w, http.StatusBadRequest, "no matching clients selected")
		return
	}

	nodesToSync := make(map[int64]bool)
	affected := 0
	skipped := 0

	switch action {
	case "attach_inbounds":
		if len(req.InboundIDs) == 0 {
			writeError(w, http.StatusBadRequest, "inbound_ids required for attach_inbounds")
			return
		}
		inbs := make([]*models.Inbound, 0, len(req.InboundIDs))
		for _, inbID := range req.InboundIDs {
			inb, err := s.store.GetInboundByID(ctx, inbID)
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
			inbs = append(inbs, inb)
		}
		for i := range targets {
			cl := &targets[i]
			existingSet := make(map[int64]bool)
			for _, ai := range cl.AttachedInbounds {
				existingSet[ai.InboundID] = true
			}
			changed := false
			for _, inb := range inbs {
				if existingSet[inb.ID] {
					continue
				}
				cfgJSON, err := s.generateConfigForInbound(ctx, inb, cl.EmailOrName, cl.MaxDevices)
				if err != nil {
					continue
				}
				if _, err := s.store.UpsertClientInbound(ctx, &models.ClientInbound{
					ClientID:   cl.ID,
					InboundID:  inb.ID,
					ConfigJSON: cfgJSON,
					Enabled:    cl.Enabled,
				}); err == nil {
					nodesToSync[inb.NodeID] = true
					changed = true
				}
			}
			if changed {
				affected++
			} else {
				skipped++
			}
		}

	case "detach_inbounds":
		if len(req.InboundIDs) == 0 {
			writeError(w, http.StatusBadRequest, "inbound_ids required for detach_inbounds")
			return
		}
		detachSet := make(map[int64]bool, len(req.InboundIDs))
		for _, id := range req.InboundIDs {
			detachSet[id] = true
		}
		for i := range targets {
			cl := &targets[i]
			remaining := make([]models.ClientInbound, 0)
			toRemove := make([]models.ClientInbound, 0)
			for _, ai := range cl.AttachedInbounds {
				if detachSet[ai.InboundID] {
					toRemove = append(toRemove, ai)
				} else {
					remaining = append(remaining, ai)
				}
			}
			if len(toRemove) == 0 || len(remaining) == 0 {
				skipped++
				continue
			}
			detachFailed := false
			for _, rm := range toRemove {
				if err := s.store.DeleteClientInbound(ctx, cl.ID, rm.InboundID); err != nil {
					detachFailed = true
					continue
				}
				nodesToSync[rm.NodeID] = true
			}
			if detachFailed {
				skipped++
				continue
			}
			if detachSet[cl.InboundID] {
				cl.InboundID = remaining[0].InboundID
				cl.ConfigJSON = remaining[0].ConfigJSON
				if err := s.store.UpdateClient(ctx, cl); err != nil {
					skipped++
					continue
				}
				nodesToSync[remaining[0].NodeID] = true
			}
			affected++
		}

	case "adjust_expiry":
		if req.Days < -36500 || req.Days > 36500 || req.Hours < -876000 || req.Hours > 876000 {
			writeError(w, http.StatusBadRequest, "days or hours is out of range")
			return
		}
		totalSec := int64(req.Days)*86400 + int64(req.Hours)*3600
		if totalSec == 0 {
			writeError(w, http.StatusBadRequest, "days or hours must be non-zero")
			return
		}
		delta := time.Duration(totalSec) * time.Second
		for i := range targets {
			cl := &targets[i]
			if cl.ExpiryTime == nil {
				if cl.OnHold && cl.FirstConnectedAt == nil && cl.OnHoldDurationSec > 0 {
					if totalSec > 0 && cl.OnHoldDurationSec > 3153600000-totalSec {
						skipped++
						continue
					}
					nextSec := cl.OnHoldDurationSec + totalSec
					if nextSec < 0 {
						nextSec = 0
					}
					if nextSec > 3153600000 {
						skipped++
						continue
					}
					cl.OnHoldDurationSec = nextSec
					if err := s.store.UpdateClientWithQuotaCheck(ctx, cl, admin.Role != models.RoleSuperAdmin); err == nil {
						affected++
						s.collectClientNodes(ctx, cl.ID, nodesToSync)
					}
					continue
				}
				skipped++
				continue
			}
			next := cl.ExpiryTime.Add(delta)
			cl.ExpiryTime = &next
			if err := s.store.UpdateClientWithQuotaCheck(ctx, cl, admin.Role != models.RoleSuperAdmin); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "adjust_traffic":
		if math.IsNaN(req.TrafficGB) || math.IsInf(req.TrafficGB, 0) || math.IsNaN(req.TrafficMB) || math.IsInf(req.TrafficMB, 0) || req.TrafficGB < -1048576 || req.TrafficGB > 1048576 || req.TrafficMB < -1073741824 || req.TrafficMB > 1073741824 {
			writeError(w, http.StatusBadRequest, "traffic adjustment is out of range")
			return
		}
		addBytes := req.TrafficBytes
		if addBytes == 0 && req.TrafficGB != 0 {
			addBytes = int64(math.Round(req.TrafficGB * 1024 * 1024 * 1024))
		}
		if addBytes == 0 && req.TrafficMB != 0 {
			addBytes = int64(math.Round(req.TrafficMB * 1024 * 1024))
		}
		if addBytes == 0 {
			writeError(w, http.StatusBadRequest, "traffic_gb, traffic_mb, or traffic_bytes must be non-zero")
			return
		}
		for i := range targets {
			cl := &targets[i]
			if cl.TrafficLimitBytes == 0 && addBytes < 0 {
				skipped++
				continue
			}
			if addBytes > 0 && cl.TrafficLimitBytes > 9223372036854775807-addBytes {
				skipped++
				continue
			}
			nextLimit := cl.TrafficLimitBytes + addBytes
			if nextLimit < 0 {
				nextLimit = 0
			}
			cl.TrafficLimitBytes = nextLimit
			if err := s.store.UpdateClientWithQuotaCheck(ctx, cl, admin.Role != models.RoleSuperAdmin); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "set_group":
		var gid *int64
		if req.TargetGroupID != nil && *req.TargetGroupID > 0 {
			if _, status, loadErr := s.loadAccessibleClientGroup(ctx, admin, *req.TargetGroupID); loadErr != nil {
				writeError(w, status, "target group not found")
				return
			}
			v := *req.TargetGroupID
			gid = &v
		}
		for i := range targets {
			cl := &targets[i]
			cl.GroupID = gid
			if err := s.store.UpdateClient(ctx, cl); err == nil {
				affected++
			}
		}

	case "enable", "disable":
		nextEnabled := action == "enable"
		if nextEnabled && admin.Role != models.RoleSuperAdmin {
			if err := checkResellerTrafficAndExpiry(admin); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		for i := range targets {
			cl := &targets[i]
			if nextEnabled && admin.Role != models.RoleSuperAdmin {
				if err := checkResellerClientExpiry(admin, cl.ExpiryTime, cl.OnHold, cl.OnHoldDurationSec, cl.FirstConnectedAt); err != nil {
					skipped++
					continue
				}
			}
			if err := s.store.SetClientEnabled(ctx, cl.ID, nextEnabled); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "reset_traffic":
		for i := range targets {
			cl := &targets[i]
			if err := s.store.ResetClientTrafficWithQuotaCheck(ctx, cl.ID, admin.Role != models.RoleSuperAdmin); err == nil {
				affected++
				s.collectClientNodes(ctx, cl.ID, nodesToSync)
			}
		}

	case "delete":
		for i := range targets {
			cl := &targets[i]
			s.collectClientNodes(ctx, cl.ID, nodesToSync)
			if err := s.store.SoftDeleteClient(ctx, cl.ID); err == nil {
				affected++
			}
		}

	default:
		writeError(w, http.StatusBadRequest, "unsupported bulk action: "+action)
		return
	}

	s.syncNodeSet(ctx, nodesToSync)
	writeJSON(w, http.StatusOK, map[string]any{
		"action":   action,
		"affected": affected,
		"skipped":  skipped,
	})
}

func (s *Server) collectClientNodes(ctx context.Context, clientID int64, dst map[int64]bool) {
	if ids, err := s.store.ListNodeIDsForClient(ctx, clientID); err == nil {
		for _, id := range ids {
			if id > 0 {
				dst[id] = true
			}
		}
	}
}

func (s *Server) syncNodeSet(ctx context.Context, nodes map[int64]bool) {
	if s.hub == nil {
		return
	}
	for nid := range nodes {
		if nid > 0 {
			_ = s.hub.PushSyncState(ctx, nid)
		}
	}
}

func (s *Server) checkResellerCanUseInbound(admin *models.Admin, inb *models.Inbound) error {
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

func (s *Server) generateConfigForInbound(ctx context.Context, inb *models.Inbound, emailOrName string, maxDevices int) (string, error) {
	existingJoin, err := s.store.ListClientInboundsByInbound(ctx, inb.ID)
	if err != nil {
		return "", err
	}
	existingClients := make([]models.Client, 0, len(existingJoin))
	for _, ci := range existingJoin {
		existingClients = append(existingClients, models.Client{ConfigJSON: ci.ConfigJSON})
	}
	return generateClientConfigJSON(inb, emailOrName, maxDevices, existingClients)
}
