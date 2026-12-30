package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
)

type hostPayload struct {
	InboundID        flexInt64 `json:"inbound_id"`
	Remark           string    `json:"remark"`
	Address          string    `json:"address"`
	Port             *int      `json:"port"`
	Security         string    `json:"security"`
	SNI              string    `json:"sni"`
	HTTPHost         string    `json:"http_host"`
	Path             string    `json:"path"`
	Fingerprint      string    `json:"fingerprint"`
	ALPN             []string  `json:"alpn"`
	PinnedCertSHA256 string    `json:"pinned_cert_sha256"`
	ECHConfigList    string    `json:"ech_config_list"`
	XHTTPExtraJSON   string    `json:"xhttp_extra_json"`
	AllowInsecure    *bool     `json:"allow_insecure"`
	Enabled          *bool     `json:"enabled"`
	SortOrder        *int      `json:"sort_order"`
}

type reorderHostsPayload struct {
	InboundID flexInt64 `json:"inbound_id"`
	IDs       []string  `json:"ids"`
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var inboundID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("inbound_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			inboundID = parsed
		}
	}

	hosts, err := s.store.ListInboundHosts(r.Context(), inboundID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load hosts")
		return
	}

	if admin.Role != models.RoleSuperAdmin {
		hosts = filterHostsForReseller(admin, hosts)
	}
	page, ok := paginateList(w, r, hosts)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": page})
}

func (s *Server) handleCreateHost(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req hostPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid host payload")
		return
	}

	inboundID := int64(req.InboundID)
	req.Address = strings.TrimSpace(req.Address)
	if inboundID <= 0 || req.Address == "" {
		writeError(w, http.StatusBadRequest, "inbound_id and address are required")
		return
	}

	inb, err := s.store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to verify target inbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, inb.NodeID, inb.ID) {
		writeError(w, http.StatusForbidden, "permission denied for target inbound")
		return
	}

	port := 0
	if req.Port != nil {
		port = *req.Port
	}
	if port < 0 || port > 65535 {
		writeError(w, http.StatusBadRequest, "port must be between 0 and 65535")
		return
	}

	security := normalizeHostSecurity(req.Security)
	if security == "" {
		writeError(w, http.StatusBadRequest, "security must be same, tls, or none")
		return
	}

	xhttpExtra := strings.TrimSpace(req.XHTTPExtraJSON)
	if xhttpExtra != "" && !json.Valid([]byte(xhttpExtra)) {
		writeError(w, http.StatusBadRequest, "xhttp_extra_json must be valid JSON")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	allowInsecure := false
	if req.AllowInsecure != nil {
		allowInsecure = *req.AllowInsecure
	}
	sortOrder := 0
	if req.SortOrder != nil {
		sortOrder = *req.SortOrder
	}

	host := &models.InboundHost{
		InboundID:        inboundID,
		Remark:           stripControlChars(req.Remark),
		Address:          req.Address,
		Port:             port,
		Security:         security,
		SNI:              strings.TrimSpace(req.SNI),
		HTTPHost:         strings.TrimSpace(req.HTTPHost),
		Path:             strings.TrimSpace(req.Path),
		Fingerprint:      strings.TrimSpace(req.Fingerprint),
		ALPN:             cleanStringList(req.ALPN),
		PinnedCertSHA256: strings.TrimSpace(req.PinnedCertSHA256),
		ECHConfigList:    strings.TrimSpace(req.ECHConfigList),
		XHTTPExtraJSON:   xhttpExtra,
		AllowInsecure:    allowInsecure,
		Enabled:          enabled,
		SortOrder:        sortOrder,
	}

	if err := validateInboundHostValues(host); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.store.CreateInboundHost(r.Context(), host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create host: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"host": created})
}

func (s *Server) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid host id")
		return
	}

	existing, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load host")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, existing.NodeID, existing.InboundID) {
		writeError(w, http.StatusForbidden, "permission denied for host")
		return
	}

	var req hostPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid host payload")
		return
	}

	if int64(req.InboundID) > 0 && int64(req.InboundID) != existing.InboundID {
		inb, err := s.store.GetInboundByID(r.Context(), int64(req.InboundID))
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "target inbound not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to verify target inbound")
			return
		}
		if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, inb.NodeID, inb.ID) {
			writeError(w, http.StatusForbidden, "permission denied for target inbound")
			return
		}
		existing.InboundID = inb.ID
	}

	if strings.TrimSpace(req.Address) != "" {
		existing.Address = strings.TrimSpace(req.Address)
	}
	existing.Remark = stripControlChars(req.Remark)
	if req.Port != nil {
		if *req.Port < 0 || *req.Port > 65535 {
			writeError(w, http.StatusBadRequest, "port must be between 0 and 65535")
			return
		}
		existing.Port = *req.Port
	}
	if strings.TrimSpace(req.Security) != "" {
		sec := normalizeHostSecurity(req.Security)
		if sec == "" {
			writeError(w, http.StatusBadRequest, "security must be same, tls, or none")
			return
		}
		existing.Security = sec
	}
	existing.SNI = strings.TrimSpace(req.SNI)
	existing.HTTPHost = strings.TrimSpace(req.HTTPHost)
	existing.Path = strings.TrimSpace(req.Path)
	existing.Fingerprint = strings.TrimSpace(req.Fingerprint)
	if req.ALPN != nil {
		existing.ALPN = cleanStringList(req.ALPN)
	}
	existing.PinnedCertSHA256 = strings.TrimSpace(req.PinnedCertSHA256)
	existing.ECHConfigList = strings.TrimSpace(req.ECHConfigList)
	xhttpExtra := strings.TrimSpace(req.XHTTPExtraJSON)
	if xhttpExtra != "" && !json.Valid([]byte(xhttpExtra)) {
		writeError(w, http.StatusBadRequest, "xhttp_extra_json must be valid JSON")
		return
	}
	existing.XHTTPExtraJSON = xhttpExtra
	if req.AllowInsecure != nil {
		existing.AllowInsecure = *req.AllowInsecure
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.SortOrder != nil {
		existing.SortOrder = *req.SortOrder
	}

	if err := validateInboundHostValues(existing); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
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

func (s *Server) handleToggleHost(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid host id")
		return
	}
	existing, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load host")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, existing.NodeID, existing.InboundID) {
		writeError(w, http.StatusForbidden, "permission denied for host")
		return
	}
	enabled, err := s.store.ToggleInboundHost(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to toggle host")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled})
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid host id")
		return
	}
	existing, err := s.store.GetInboundHostByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load host")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, existing.NodeID, existing.InboundID) {
		writeError(w, http.StatusForbidden, "permission denied for host")
		return
	}
	if err := s.store.DeleteInboundHost(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete host")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func validateInboundHostValues(host *models.InboundHost) error {
	if host == nil {
		return fmt.Errorf("host is required")
	}
	if len(host.Remark) > 256 {
		return fmt.Errorf("remark must be 256 characters or fewer")
	}
	if host.Address == "" || len(host.Address) > 253 || strings.ContainsAny(host.Address, " \t\r\n/@#?\\") {
		return fmt.Errorf("address must be a hostname or IP without scheme, path, or whitespace")
	}
	for _, r := range host.Address {
		if r < 33 || r == 127 {
			return fmt.Errorf("address contains invalid characters")
		}
	}
	for _, field := range []struct {
		name  string
		value string
		max   int
	}{
		{"sni", host.SNI, 253},
		{"http_host", host.HTTPHost, 253},
		{"path", host.Path, 2048},
		{"fingerprint", host.Fingerprint, 64},
		{"pinned_cert_sha256", host.PinnedCertSHA256, 128},
		{"ech_config_list", host.ECHConfigList, 8192},
		{"xhttp_extra_json", host.XHTTPExtraJSON, 65536},
	} {
		if len(field.value) > field.max {
			return fmt.Errorf("%s is too long", field.name)
		}
		for _, r := range field.value {
			if r < 32 || r == 127 {
				return fmt.Errorf("%s contains invalid characters", field.name)
			}
		}
	}
	if strings.ContainsAny(host.SNI, " /@#?\\") || strings.ContainsAny(host.HTTPHost, " /@#?\\") {
		return fmt.Errorf("sni and http_host must be hostnames without scheme or path")
	}
	if strings.Contains(host.Path, "#") || strings.Contains(host.Path, " ") {
		return fmt.Errorf("path must not contain spaces or fragments")
	}
	if len(host.ALPN) > 16 {
		return fmt.Errorf("alpn must contain at most 16 values")
	}
	for _, value := range host.ALPN {
		if value == "" || len(value) > 32 || strings.ContainsAny(value, " \t\r\n,") {
			return fmt.Errorf("alpn values must be 1 to 32 characters without spaces or commas")
		}
	}
	if host.SortOrder < -1000000 || host.SortOrder > 1000000 {
		return fmt.Errorf("sort_order is out of range")
	}
	return nil
}

func (s *Server) handleReorderHosts(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req reorderHostsPayload
	if err := decodeJSON(r, &req); err != nil || len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "ids list is required")
		return
	}
	if len(req.IDs) > 1000 {
		writeError(w, http.StatusBadRequest, "ids list must contain at most 1000 hosts")
		return
	}
	inboundID := int64(req.InboundID)
	if inboundID <= 0 {
		writeError(w, http.StatusBadRequest, "inbound_id is required")
		return
	}
	inb, err := s.store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "inbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load inbound")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, inb.NodeID, inb.ID) {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	ids := make([]string, 0, len(req.IDs))
	seen := make(map[string]bool, len(req.IDs))
	for _, rawID := range req.IDs {
		id := strings.TrimSpace(rawID)
		if id == "" || len(id) > 128 {
			writeError(w, http.StatusBadRequest, "ids must contain valid host ids")
			return
		}
		if seen[id] {
			writeError(w, http.StatusBadRequest, "ids must not contain duplicates")
			return
		}
		seen[id] = true
		host, err := s.store.GetInboundHostByID(r.Context(), id)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "host not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to load host")
			return
		}
		if host.InboundID != inboundID {
			writeError(w, http.StatusBadRequest, "all hosts must belong to inbound_id")
			return
		}
		if admin.Role != models.RoleSuperAdmin && !resellerCanAccessInbound(admin, host.NodeID, host.InboundID) {
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}
		ids = append(ids, id)
	}
	if err := s.store.ReorderInboundHosts(r.Context(), inboundID, ids); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reorder hosts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "reordered"})
}

func normalizeHostSecurity(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "same"
	}
	switch s {
	case "same", "tls", "none":
		return s
	default:
		return ""
	}
}

func cleanStringList(vals []string) []string {
	out := make([]string, 0, len(vals))
	seen := make(map[string]bool, len(vals))
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func resellerCanAccessInbound(admin *models.Admin, nodeID, inboundID int64) bool {
	return canAccessInboundID(admin, inboundID, nodeID)
}

func filterHostsForReseller(admin *models.Admin, list []models.InboundHost) []models.InboundHost {
	out := make([]models.InboundHost, 0, len(list))
	for _, h := range list {
		if resellerCanAccessInbound(admin, h.NodeID, h.InboundID) {
			out = append(out, h)
		}
	}
	return out
}
