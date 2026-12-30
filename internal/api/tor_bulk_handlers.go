package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/nodeagent/tor"
	"mixgate/internal/torexit"
	"mixgate/internal/vpnproviders"
)

const (
	torBulkMaxCountries = 249
	torBulkFirstPort    = 19050
	torBulkLastPort     = 65535
)

var torBulkLocks sync.Map

func acquireTorBulkLock(nodeID int64) (*sync.Mutex, bool) {
	lockAny, _ := torBulkLocks.LoadOrStore(nodeID, &sync.Mutex{})
	lock := lockAny.(*sync.Mutex)
	if !lock.TryLock() {
		return nil, false
	}
	return lock, true
}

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

	lock, acquired := acquireTorBulkLock(nodeID)
	if !acquired {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusConflict, "tor bulk create already in progress for this node; wait for it to finish and retry")
		return
	}
	defer lock.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	existing, err := s.store.ListOutbounds(ctx, nodeID, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing outbounds")
		return
	}
	inbounds, err := s.store.ListInbounds(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing inbounds")
		return
	}
	tunnels, err := s.store.ListTunnels(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing tunnels")
		return
	}
	takenTags := make(map[string]bool, len(existing))
	usedPorts := make(map[int]bool)
	for _, inbound := range inbounds {
		usedPorts[inbound.ListenPort] = true
	}
	for _, tunnel := range tunnels {
		if tunnel.IranNodeID == nodeID {
			usedPorts[tunnel.ListenPort] = true
			usedPorts[tunnel.TransportPort] = true
		}
		if tunnel.ForeignNodeID == nodeID {
			usedPorts[tunnel.TransportPort] = true
		}
	}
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

	type torBulkPlanned struct {
		code       string
		port       int
		resultSlot int
		outbound   *models.Outbound
	}
	planned := make([]torBulkPlanned, 0, len(requested))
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
		planned = append(planned, torBulkPlanned{
			code:       code,
			port:       port,
			resultSlot: len(results),
			outbound: &models.Outbound{
				NodeID:       nodeID,
				Tag:          tag,
				Protocol:     "tor",
				SettingsJSON: normalizedJSON,
				Enabled:      enabled,
			},
		})
		results = append(results, torBulkResult{ExitCountry: code, Status: "created", Tag: tag, SocksPort: port})
		existingByCountry[code] = torBulkResult{ExitCountry: code, Status: "skipped", Tag: tag, SocksPort: port, Error: "already_exists"}
	}

	if len(planned) > 0 {
		outs := make([]*models.Outbound, len(planned))
		for i, item := range planned {
			outs[i] = item.outbound
		}
		stored, createErrs := s.store.CreateOutboundsBulk(ctx, outs)
		for i, item := range planned {
			if createErrs[i] != nil || stored[i] == nil {
				result := torBulkResult{ExitCountry: item.code, Status: "error", Tag: item.outbound.Tag, SocksPort: item.port, Error: "failed to create outbound"}
				if createErrs[i] != nil && strings.Contains(strings.ToLower(createErrs[i].Error()), "unique") {
					result.Error = "outbound tag already exists on this node"
				}
				results[item.resultSlot] = result
				itemErrors = append(itemErrors, result)
				delete(existingByCountry, item.code)
				continue
			}
			outbound := stored[i]
			created = append(created, redactOutboundForResponse(outbound))
			results[item.resultSlot].OutboundID = outbound.ID
			results[item.resultSlot].Tag = outbound.Tag
			prior := existingByCountry[item.code]
			prior.OutboundID = outbound.ID
			prior.Tag = outbound.Tag
			existingByCountry[item.code] = prior
		}
	}

	if len(created) > 0 {
		syncCtx, syncCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
		s.pushNodeSync(syncCtx, nodeID)
		syncCancel()
	}
	status := http.StatusOK
	if len(created) > 0 {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{
		"created":        created,
		"results":        results,
		"skipped":        skipped,
		"errors":         itemErrors,
		"count":          len(created),
		"created_count":  len(created),
		"skipped_count":  len(skipped),
		"error_count":    len(itemErrors),
		"sync_coalesced": true,
		"tor_capacity": map[string]any{
			"max_running_instances": tor.DefaultMaxInstances,
			"env":                   "MIXGATE_TOR_MAX_INSTANCES",
			"note":                  "created locations beyond the node tor capacity stay queued and start automatically when a slot frees; routed locations take priority; raise MIXGATE_TOR_MAX_INSTANCES on the node only if it has enough RAM (roughly 30-80 MB per running tor instance, so " + strconv.Itoa(tor.DefaultMaxInstances) + " running instances need about 1-2.5 GB)",
		},
	})
}
