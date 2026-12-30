package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"mixgate/internal/agenthub"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/torexit"
	"mixgate/internal/vpnproviders"
)

const (
	torBulkMaxCountries = 249
	torBulkFirstPort    = 19050
	torBulkLastPort     = 65535
)

var torBulkMu sync.Mutex

type torBulkRequest struct {
	NodeID        flexInt64 `json:"node_id"`
	TagPrefix     string    `json:"tag_prefix"`
	ExitCountries []string  `json:"exit_countries"`
	All           bool      `json:"all"`
	Enabled       *bool     `json:"enabled"`
}

type torBulkResult struct {
	ExitCountry string `json:"exit_country"`
	Status      string `json:"status"`
	OutboundID  int64  `json:"outbound_id,omitempty"`
	Tag         string `json:"tag,omitempty"`
	SocksPort   int    `json:"socks_port,omitempty"`
	Error       string `json:"error,omitempty"`
}

func torBulkTagPrefix(raw string) (string, bool) {
	prefix := strings.TrimSpace(raw)
	if prefix == "" {
		return "tor", true
	}
	if len(prefix) > 64 || strings.ContainsAny(prefix, " \t\r\n") {
		return "", false
	}
	return prefix, true
}

func torBulkTag(prefix string, exitCountry string) string {
	if exitCountry == "" {
		return prefix + "-any"
	}
	return prefix + "-" + strings.ToLower(exitCountry)
}

func (s *Server) handleCreateTorOutboundsBulk(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req torBulkRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid tor bulk payload")
		return
	}
	nodeID := int64(req.NodeID)
	if !s.verifyOutboundTargetNode(w, r, admin, nodeID) {
		return
	}
	prefix, ok := torBulkTagPrefix(req.TagPrefix)
	if !ok {
		writeError(w, http.StatusBadRequest, "tag_prefix must be at most 64 characters without whitespace")
		return
	}
	requested := req.ExitCountries
	if req.All {
		requested = torexit.Codes()
	}
	if len(requested) == 0 {
		writeError(w, http.StatusBadRequest, "exit_countries must contain at least one country, or set all to true")
		return
	}
	if len(requested) > torBulkMaxCountries {
		writeError(w, http.StatusBadRequest, "exit_countries must contain at most 249 countries per batch")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	torBulkMu.Lock()
	defer torBulkMu.Unlock()

	existing, err := s.store.ListOutbounds(r.Context(), nodeID, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing outbounds")
		return
	}
	takenTags := make(map[string]bool, len(existing))
	usedPorts := make(map[int]bool)
	existingByCountry := make(map[string]torBulkResult)
	for _, outbound := range existing {
		takenTags[outbound.Tag] = true
		if !strings.EqualFold(strings.TrimSpace(outbound.Protocol), "tor") {
			continue
		}
		var cfg TorOutboundSettings
		_ = json.Unmarshal([]byte(outbound.SettingsJSON), &cfg)
		port := agenthub.TorSocksPort(outbound.ID, cfg.SocksPort)
		usedPorts[port] = true
		if code, valid := torexit.Normalize(cfg.ExitCountry); valid {
			if _, seen := existingByCountry[code]; !seen {
				existingByCountry[code] = torBulkResult{
					ExitCountry: code,
					Status:      "skipped",
					OutboundID:  outbound.ID,
					Tag:         outbound.Tag,
					SocksPort:   port,
					Error:       "already_exists",
				}
			}
		}
	}

	created := make([]models.Outbound, 0, len(requested))
	results := make([]torBulkResult, 0, len(requested))
	skipped := make([]torBulkResult, 0)
	itemErrors := make([]torBulkResult, 0)
	seenInRequest := make(map[string]bool, len(requested))
	nextPort := torBulkFirstPort
	allocatePort := func() (int, bool) {
		for nextPort <= torBulkLastPort && usedPorts[nextPort] {
			nextPort++
		}
		if nextPort > torBulkLastPort {
			return 0, false
		}
		port := nextPort
		usedPorts[port] = true
		nextPort++
		return port, true
	}

	for _, raw := range requested {
		code, valid := torexit.Normalize(raw)
		if !valid {
			result := torBulkResult{
				ExitCountry: strings.ToUpper(strings.TrimSpace(raw)),
				Status:      "error",
				Error:       "invalid exit country code",
			}
			results = append(results, result)
			itemErrors = append(itemErrors, result)
			continue
		}
		if seenInRequest[code] {
			result := torBulkResult{ExitCountry: code, Status: "skipped", Error: "duplicate_in_request"}
			results = append(results, result)
			skipped = append(skipped, result)
			continue
		}
		seenInRequest[code] = true
		if prior, exists := existingByCountry[code]; exists {
			results = append(results, prior)
			skipped = append(skipped, prior)
			continue
		}
		port, allocated := allocatePort()
		if !allocated {
			result := torBulkResult{ExitCountry: code, Status: "error", Error: "no free tor socks port available on this node"}
			results = append(results, result)
			itemErrors = append(itemErrors, result)
			continue
		}
		settings, marshalErr := json.Marshal(TorOutboundSettings{
			SocksPort:   port,
			Provider:    "tor",
			ExitCountry: code,
		})
		if marshalErr != nil {
			result := torBulkResult{ExitCountry: code, Status: "error", SocksPort: port, Error: "failed to encode tor settings"}
			results = append(results, result)
			itemErrors = append(itemErrors, result)
			continue
		}
		normalizedJSON, validateErr := validateAndNormalizeOutboundSettings("tor", settings)
		if validateErr != nil {
			result := torBulkResult{ExitCountry: code, Status: "error", SocksPort: port, Error: validateErr.Error()}
			results = append(results, result)
			itemErrors = append(itemErrors, result)
			continue
		}
		tag := vpnproviders.DedupeTag(torBulkTag(prefix, code), takenTags)
		outbound, createErr := s.store.CreateOutbound(r.Context(), &models.Outbound{
			NodeID:       nodeID,
			Tag:          tag,
			Protocol:     "tor",
			SettingsJSON: normalizedJSON,
			Enabled:      enabled,
		})
		if createErr != nil {
			result := torBulkResult{ExitCountry: code, Status: "error", Tag: tag, SocksPort: port, Error: "failed to create outbound"}
			if strings.Contains(strings.ToLower(createErr.Error()), "unique") {
				result.Error = "outbound tag already exists on this node"
			}
			results = append(results, result)
			itemErrors = append(itemErrors, result)
			continue
		}
		created = append(created, redactOutboundForResponse(outbound))
		result := torBulkResult{
			ExitCountry: code,
			Status:      "created",
			OutboundID:  outbound.ID,
			Tag:         outbound.Tag,
			SocksPort:   port,
		}
		results = append(results, result)
		existingByCountry[code] = torBulkResult{
			ExitCountry: code,
			Status:      "skipped",
			OutboundID:  outbound.ID,
			Tag:         outbound.Tag,
			SocksPort:   port,
			Error:       "already_exists",
		}
	}

	if len(created) > 0 {
		s.pushNodeSync(r.Context(), nodeID)
	}
	status := http.StatusOK
	if len(created) > 0 {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{
		"created":       created,
		"results":       results,
		"skipped":       skipped,
		"errors":        itemErrors,
		"count":         len(created),
		"created_count": len(created),
		"skipped_count": len(skipped),
		"error_count":   len(itemErrors),
	})
}
