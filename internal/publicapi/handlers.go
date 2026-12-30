package publicapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/subserver"
	"mixgate/internal/wgconf"
)

type ExportResult struct {
	Protocol   string
	Configs    []models.ExportedConfigItem
	PrimaryURI string
	QRPayload  string
}

type Deps struct {
	Store                *database.Store
	Config               *config.Config
	Events               *events.Bus
	GenerateClientConfig func(inb *models.Inbound, name string, maxDevices int, existing []models.Client) (string, error)
	Export               func(ctx context.Context, client *models.Client) (*ExportResult, error)
	PushSync             func(ctx context.Context, nodeID int64)
	EnrichOnline         func(c *models.Client)
	BindRemote           func(ctx context.Context, admin *models.Admin, localClientID int64, panelID int64, remoteInboundID string, email string, trafficLimit int64, expiry *time.Time, maxDevices int) error
}

type Handler struct {
	deps    Deps
	limiter *rateLimiter
}

func New(deps Deps) *Handler {
	return &Handler{deps: deps, limiter: newRateLimiter()}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/openapi.json", h.handleOpenAPI)

	mux.HandleFunc("GET /api/v1/info", h.authenticate(ScopeInfoRead, h.handleInfo))
	mux.HandleFunc("GET /api/v1/nodes", h.authenticate(ScopeNodesRead, h.handleNodes))
	mux.HandleFunc("GET /api/v1/inbounds", h.authenticate(ScopeInboundsRead, h.handleInbounds))
	mux.HandleFunc("GET /api/v1/groups", h.authenticate(ScopeClientsRead, h.handleGroups))
	mux.HandleFunc("GET /api/v1/tunnels", h.authenticate(ScopeTunnelsRead, h.handleTunnels))

	mux.HandleFunc("GET /api/v1/clients", h.authenticate(ScopeClientsRead, h.handleListClients))
	mux.HandleFunc("POST /api/v1/clients", h.authenticate(ScopeClientsWrite, h.handleCreateClient))
	mux.HandleFunc("GET /api/v1/clients/by-name/{name}", h.authenticate(ScopeClientsRead, h.handleGetClientByName))
	mux.HandleFunc("GET /api/v1/clients/{id}", h.authenticate(ScopeClientsRead, h.handleGetClient))
	mux.HandleFunc("GET /api/v1/clients/{id}/{action}", h.authenticate(ScopeClientsRead, h.handleClientAction))
	mux.HandleFunc("PATCH /api/v1/clients/{id}", h.authenticate(ScopeClientsWrite, h.handleUpdateClient))
	mux.HandleFunc("POST /api/v1/clients/{id}/renew", h.authenticate(ScopeClientsWrite, h.handleRenewClient))
	mux.HandleFunc("POST /api/v1/clients/{id}/reset-traffic", h.authenticate(ScopeClientsWrite, h.handleResetTraffic))
	mux.HandleFunc("POST /api/v1/clients/{id}/toggle", h.authenticate(ScopeClientsWrite, h.handleToggleClient))
	mux.HandleFunc("DELETE /api/v1/clients/{id}", h.authenticate(ScopeClientsWrite, h.handleDeleteClient))

	mux.HandleFunc("GET /api/v1/admins", h.authenticate(ScopeAdminsWrite, h.handleListAdmins))
	mux.HandleFunc("POST /api/v1/admins", h.authenticate(ScopeAdminsWrite, h.handleCreateAdmin))
	mux.HandleFunc("PATCH /api/v1/admins/{id}", h.authenticate(ScopeAdminsWrite, h.handleUpdateAdmin))
}

func decodeBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

type clientView struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	AdminID           int64      `json:"admin_id"`
	InboundID         int64      `json:"inbound_id"`
	InboundIDs        []int64    `json:"inbound_ids,omitempty"`
	InboundTag        string     `json:"inbound_tag"`
	Protocol          string     `json:"protocol"`
	NodeID            int64      `json:"node_id"`
	NodeName          string     `json:"node_name"`
	GroupID           *int64     `json:"group_id,omitempty"`
	Note              string     `json:"note,omitempty"`
	SubToken          string     `json:"sub_token"`
	SubURL            string     `json:"sub_url"`
	Status            string     `json:"status"`
	Enabled           bool       `json:"enabled"`
	Online            bool       `json:"online"`
	OnlineDeviceCount int        `json:"online_device_count"`
	OnlineIPs         []string   `json:"online_ips,omitempty"`
	LastOnlineAt      *time.Time `json:"last_online_at,omitempty"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64      `json:"traffic_used_bytes"`
	UploadBytes       int64      `json:"upload_bytes"`
	DownloadBytes     int64      `json:"download_bytes"`
	RemainingBytes    int64      `json:"remaining_bytes"`
	ExpiryTime        *time.Time `json:"expiry_time"`
	RemainingDays     int64      `json:"remaining_days"`
	OnHold            bool       `json:"on_hold"`
	OnHoldDurationSec int64      `json:"on_hold_duration_sec"`
	MaxDevices        int        `json:"max_devices"`
	CreatedAt         time.Time  `json:"created_at"`
}

func (h *Handler) toClientView(ctx context.Context, c *models.Client) clientView {
	now := time.Now().UTC()
	if h.deps.EnrichOnline != nil {
		h.deps.EnrichOnline(c)
	}
	inbIDs := c.InboundIDs
	if len(inbIDs) == 0 && c.ID > 0 {
		if attached, err := h.deps.Store.ListClientInboundsByClient(ctx, c.ID); err == nil && len(attached) > 0 {
			inbIDs = make([]int64, 0, len(attached))
			for _, ci := range attached {
				inbIDs = append(inbIDs, ci.InboundID)
			}
		} else if c.InboundID > 0 {
			inbIDs = []int64{c.InboundID}
		}
	}
	onlineIPs := c.OnlineIPs
	if onlineIPs == nil {
		onlineIPs = []string{}
	}
	return clientView{
		ID:                c.ID,
		Name:              c.EmailOrName,
		AdminID:           c.AdminID,
		InboundID:         c.InboundID,
		InboundIDs:        inbIDs,
		InboundTag:        c.InboundTag,
		Protocol:          c.InboundProtocol,
		NodeID:            c.NodeID,
		NodeName:          c.NodeName,
		GroupID:           c.GroupID,
		Note:              c.Note,
		SubToken:          c.SubToken,
		SubURL:            subserver.SubLink(ctx, h.deps.Store, h.deps.Config, c.SubToken),
		Status:            c.Status(now),
		Enabled:           c.Enabled,
		Online:            c.Online,
		OnlineDeviceCount: c.OnlineDeviceCount,
		OnlineIPs:         onlineIPs,
		LastOnlineAt:      c.LastOnlineAt,
		TrafficLimitBytes: c.TrafficLimitBytes,
		TrafficUsedBytes:  c.TrafficUsedBytes,
		UploadBytes:       c.UploadBytes,
		DownloadBytes:     c.DownloadBytes,
		RemainingBytes:    c.RemainingBytes(),
		ExpiryTime:        c.ExpiryTime,
		RemainingDays:     c.RemainingDays(now),
		OnHold:            c.OnHold,
		OnHoldDurationSec: c.OnHoldDurationSec,
		MaxDevices:        c.MaxDevices,
		CreatedAt:         c.CreatedAt,
	}
}

func (h *Handler) handleInfo(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	var scopeAdmin int64
	if !p.isSuper() {
		scopeAdmin = p.admin.ID
	}
	totalUsers, onlineUsers, deleted, traffic, err := h.deps.Store.GetDashboardTotals(ctx, scopeAdmin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load totals")
		return
	}
	nodes, err := h.deps.Store.ListNodes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load nodes")
		return
	}
	panels, _ := h.deps.Store.ListNodePanels(ctx)
	tunnels, _ := h.deps.Store.ListTunnels(ctx, 0)

	servers := make([]map[string]any, 0, len(nodes))
	nodesOnline := 0
	nodesTotal := 0
	for _, n := range nodes {
		if !p.allowsNode(n.ID) {
			continue
		}
		nodesTotal++
		if n.Status == "online" {
			nodesOnline++
		}
		servers = append(servers, map[string]any{
			"id":          n.ID,
			"name":        n.Name,
			"role":        n.NodeRole,
			"status":      n.Status,
			"cpu_usage":   n.CPUUsage,
			"ram_usage":   n.RAMUsage,
			"disk_usage":  n.DiskUsage,
			"net_rx_rate": n.NetRxRate,
			"net_tx_rate": n.NetTxRate,
		})
	}
	panelsOnline := 0
	panelTotal := 0
	if p.isSuper() {
		for _, np := range panels {
			panelTotal++
			if np.Status == models.PanelStatusOnline {
				panelsOnline++
			}
		}
	}
	up, degraded, down := 0, 0, 0
	for _, t := range tunnels {
		if !p.allowsNode(t.IranNodeID) || !p.allowsNode(t.ForeignNodeID) {
			continue
		}
		switch t.Status {
		case "up":
			up++
		case "degraded":
			degraded++
		default:
			down++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":             config.Version,
		"total_users":         totalUsers,
		"online_users":        onlineUsers,
		"deleted_clients":     deleted,
		"total_traffic_bytes": traffic,
		"nodes_total":         nodesTotal,
		"nodes_online":        nodesOnline,
		"node_panels_total":   panelTotal,
		"node_panels_online":  panelsOnline,
		"tunnels":             map[string]int{"up": up, "degraded": degraded, "down": down},
		"servers":             servers,
		"scope":               map[string]any{"admin_id": p.admin.ID, "role": p.admin.Role},
	})
}

func (h *Handler) handleNodes(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	nodes, err := h.deps.Store.ListNodes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load nodes")
		return
	}
	mix := make([]models.Node, 0)
	mixel := make([]models.Node, 0)
	for _, n := range nodes {
		if !p.allowsNode(n.ID) {
			continue
		}
		n.CertFingerprint = ""
		n.ErrorLogs = nil
		if n.NodeRole == models.NodeRoleMixel {
			mixel = append(mixel, n)
		} else {
			mix = append(mix, n)
		}
	}
	panels := make([]models.NodePanel, 0)
	if p.isSuper() {
		list, err := h.deps.Store.ListNodePanels(ctx)
		if err == nil {
			panels = list
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_mix":    mix,
		"mixel":       mixel,
		"node_panels": panels,
	})
}

func (h *Handler) handleInbounds(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := h.deps.Store.ListInbounds(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load inbounds")
		return
	}
	_ = h.deps.Store.PopulateInboundCoefficients(r.Context(), list)
	onlyEnabled := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("enabled")), "true")
	out := make([]map[string]any, 0, len(list))
	for i := range list {
		inb := list[i]
		if !p.allowsInbound(&inb) {
			continue
		}
		if onlyEnabled && !inb.Enabled {
			continue
		}
		clientCount := inb.ClientCount
		if !p.isSuper() {
			own, cErr := h.deps.Store.ListClients(r.Context(), database.ClientFilter{AdminID: p.admin.ID, InboundID: inb.ID})
			if cErr != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "failed to load inbound client count")
				return
			}
			clientCount = int64(len(own))
		}
		out = append(out, map[string]any{
			"id":                    inb.ID,
			"tag":                   inb.Tag,
			"remark":                inb.DisplayRemark(),
			"protocol":              inb.Protocol,
			"engine":                inb.Engine,
			"node_id":               inb.NodeID,
			"node_name":             inb.NodeName,
			"port":                  inb.ListenPort,
			"listen_port":           inb.ListenPort,
			"enabled":               inb.Enabled,
			"total_bytes":           inb.TotalBytes,
			"used_bytes":            inb.UsedBytes,
			"expiry_time":           inb.ExpiryTime,
			"client_count":          clientCount,
			"active_clients":        clientCount,
			"traffic_coefficient":   inb.TrafficCoefficient,
			"effective_coefficient": inb.EffectiveCoefficient,
			"coefficient_source":    inb.CoefficientSource,
		})
	}
	page, meta, ok := paginateList(w, r, out)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, mergePagination(map[string]any{"inbounds": page}, meta))
}

func (h *Handler) handleGroups(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	groups, err := h.deps.Store.ListClientGroupsForAdmin(ctx, p.admin.ID, p.isSuper())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load client groups")
		return
	}
	out := make([]models.ClientGroup, 0, len(groups))
	for _, g := range groups {
		if !p.isSuper() && len(g.DefaultInboundIDs) > 0 {
			allowed := make([]int64, 0, len(g.DefaultInboundIDs))
			for _, inbID := range g.DefaultInboundIDs {
				inb, err := h.deps.Store.GetInboundByID(ctx, inbID)
				if err == nil && p.allowsInbound(inb) {
					allowed = append(allowed, inbID)
				}
			}
			g.DefaultInboundIDs = allowed
		}
		if g.DefaultInboundIDs == nil {
			g.DefaultInboundIDs = []int64{}
		}
		out = append(out, g)
	}
	page, meta, ok := paginateList(w, r, out)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, mergePagination(map[string]any{"groups": page}, meta))
}

func (h *Handler) handleTunnels(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := h.deps.Store.ListTunnels(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load tunnels")
		return
	}
	out := make([]models.Tunnel, 0, len(list))
	for _, t := range list {
		if !p.allowsNode(t.IranNodeID) || !p.allowsNode(t.ForeignNodeID) {
			continue
		}
		out = append(out, t)
	}
	page, meta, ok := paginateList(w, r, out)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, mergePagination(map[string]any{"tunnels": page}, meta))
}

func parseID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (h *Handler) clientInScope(ctx context.Context, p *principal, c *models.Client) bool {
	if !p.isKnownRole() || c == nil {
		return false
	}
	if p.isSuper() {
		return true
	}
	if c.AdminID != p.admin.ID {
		return false
	}
	attached, err := h.deps.Store.ListClientInboundsByClient(ctx, c.ID)
	if err != nil {
		return false
	}
	if len(attached) > 0 {
		for _, ci := range attached {
			nodeID := ci.NodeID
			if nodeID == 0 {
				inb, iErr := h.deps.Store.GetInboundByID(ctx, ci.InboundID)
				if iErr != nil || inb == nil {
					return false
				}
				nodeID = inb.NodeID
			}
			if !p.allowsInbound(&models.Inbound{ID: ci.InboundID, NodeID: nodeID}) {
				return false
			}
		}
		return true
	}
	if c.InboundID > 0 {
		nodeID := c.NodeID
		if nodeID == 0 {
			inb, iErr := h.deps.Store.GetInboundByID(ctx, c.InboundID)
			if iErr != nil || inb == nil {
				return false
			}
			nodeID = inb.NodeID
		}
		return p.allowsInbound(&models.Inbound{ID: c.InboundID, NodeID: nodeID})
	}
	if c.NodeID > 0 {
		return p.allowsNode(c.NodeID)
	}
	return false
}

func checkPrincipalClientExpiry(p *principal, expiry *time.Time, onHold bool, onHoldDurationSec int64, firstConnectedAt *time.Time) error {
	if p == nil || p.admin == nil || p.isSuper() || p.admin.ExpiresAt == nil {
		return nil
	}
	if onHold && firstConnectedAt == nil {
		if onHoldDurationSec <= 0 {
			return errors.New("client expiry exceeds the reseller expiry limit")
		}
		remaining := time.Until(*p.admin.ExpiresAt)
		if remaining < 0 || onHoldDurationSec > int64(remaining/time.Second) {
			return errors.New("client expiry exceeds the reseller expiry limit")
		}
		return nil
	}
	if expiry == nil || expiry.After(*p.admin.ExpiresAt) {
		return errors.New("client expiry exceeds the reseller expiry limit")
	}
	return nil
}

func cleanPublicClientName(raw string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
}

func (h *Handler) pushSyncForClient(ctx context.Context, clientID int64, fallbackNodeID int64) {
	if h.deps.PushSync == nil {
		return
	}
	nodeIDs, err := h.deps.Store.ListNodeIDsForClient(ctx, clientID)
	if err == nil && len(nodeIDs) > 0 {
		seen := make(map[int64]bool, len(nodeIDs))
		for _, nodeID := range nodeIDs {
			if nodeID > 0 && !seen[nodeID] {
				seen[nodeID] = true
				h.deps.PushSync(ctx, nodeID)
			}
		}
		return
	}
	if fallbackNodeID > 0 {
		h.deps.PushSync(ctx, fallbackNodeID)
	}
}

func (h *Handler) loadOwnedClient(w http.ResponseWriter, r *http.Request, p *principal) (*models.Client, bool) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid client id")
		return nil, false
	}
	c, err := h.deps.Store.GetClientByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "client not found")
			return nil, false
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load client")
		return nil, false
	}
	if !p.isSuper() && c.AdminID != p.admin.ID {
		writeError(w, http.StatusNotFound, "not_found", "client not found")
		return nil, false
	}
	if !p.isSuper() && !h.clientInScope(r.Context(), p, c) {
		writeError(w, http.StatusForbidden, "forbidden", "client is outside your allowed node or inbound scope")
		return nil, false
	}
	return c, true
}

func (h *Handler) handleListClients(w http.ResponseWriter, r *http.Request, p *principal) {
	q := r.URL.Query()
	if len(q.Get("status")) > 32 || len(q.Get("search")) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_query", "status or search is too long")
		return
	}
	filter := database.ClientFilter{Status: q.Get("status"), Search: q.Get("search")}
	if raw := q.Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_query", "node_id must be a positive integer")
			return
		}
		filter.NodeID = v
	}
	if raw := q.Get("inbound_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_query", "inbound_id must be a positive integer")
			return
		}
		filter.InboundID = v
	}
	if !p.isSuper() {
		filter.AdminID = p.admin.ID
	}
	list, err := h.deps.Store.ListClients(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load clients")
		return
	}
	if !p.isSuper() {
		scoped := make([]models.Client, 0, len(list))
		for i := range list {
			if h.clientInScope(r.Context(), p, &list[i]) {
				scoped = append(scoped, list[i])
			}
		}
		list = scoped
	}
	total := len(list)
	limit, offset := 100, 0
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			writeError(w, http.StatusBadRequest, "invalid_query", "limit must be between 1 and 1000")
			return
		}
		limit = v
	}
	if raw := q.Get("offset"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid_query", "offset must be 0 or positive")
			return
		}
		offset = v
	}
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	views := make([]clientView, 0, end-offset)
	for i := offset; i < end; i++ {
		views = append(views, h.toClientView(r.Context(), &list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": views, "total": total, "limit": limit, "offset": offset})
}

func (h *Handler) handleGetClient(w http.ResponseWriter, r *http.Request, p *principal) {
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), c)})
}

func (h *Handler) handleGetClientByName(w http.ResponseWriter, r *http.Request, p *principal) {
	var scopeAdmin int64
	if !p.isSuper() {
		scopeAdmin = p.admin.ID
	}
	c, err := h.deps.Store.GetClientByName(r.Context(), r.PathValue("name"), scopeAdmin)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "client not found")
		return
	}
	if !p.isSuper() && !h.clientInScope(r.Context(), p, c) {
		writeError(w, http.StatusForbidden, "forbidden", "client is outside your allowed node or inbound scope")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), c)})
}

func (h *Handler) handleClientAction(w http.ResponseWriter, r *http.Request, p *principal) {
	if r.PathValue("action") != "export" {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	ctx := r.Context()
	if h.deps.Export == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "export is unavailable")
		return
	}
	res, err := h.deps.Export(ctx, c)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to build export")
		return
	}
	subURL := subserver.SubLink(ctx, h.deps.Store, h.deps.Config, c.SubToken)
	shareURIs := make([]string, 0)
	confFiles := make([]map[string]string, 0)
	qrs := make([]map[string]string, 0)
	wgConf := ""
	for i := range res.Configs {
		if strings.HasSuffix(strings.ToLower(res.Configs[i].Filename), ".conf") {
			res.Configs[i].Filename = wgconf.Filename(res.Configs[i].Filename, strconv.FormatInt(c.ID, 10))
		}
	}
	for _, item := range res.Configs {
		switch {
		case item.ShareURI != "":
			shareURIs = append(shareURIs, item.ShareURI)
			qrs = append(qrs, map[string]string{"label": item.Label, "payload": item.ShareURI})
		case strings.HasSuffix(strings.ToLower(item.Filename), ".conf"):
			confFiles = append(confFiles, map[string]string{"label": item.Label, "filename": item.Filename, "content": item.Content})
			qrs = append(qrs, map[string]string{"label": item.Label, "payload": item.Content})
			if wgConf == "" {
				wgConf = item.Content
			}
		default:
			confFiles = append(confFiles, map[string]string{"label": item.Label, "filename": item.Filename, "content": item.Content})
		}
	}
	qrs = append([]map[string]string{{"label": "subscription", "payload": subURL}}, qrs...)
	writeJSON(w, http.StatusOK, map[string]any{
		"client_id":    c.ID,
		"protocol":     res.Protocol,
		"sub_url":      subURL,
		"sub_page_url": subURL + "?format=html",
		"share_uris":   shareURIs,
		"share_links":  shareURIs,
		"conf_files":   confFiles,
		"wg_conf":      wgConf,
		"configs":      res.Configs,
		"primary_uri":  res.PrimaryURI,
		"qr_payloads":  qrs,
	})
}

type createClientBody struct {
	InboundID         int64   `json:"inbound_id"`
	InboundIDs        []int64 `json:"inbound_ids"`
	GroupID           *int64  `json:"group_id"`
	Note              string  `json:"note"`
	Name              string  `json:"name"`
	EmailOrName       string  `json:"email_or_name"`
	TrafficLimitBytes int64   `json:"traffic_limit_bytes"`
	ExpiryTime        string  `json:"expiry_time"`
	OnHold            bool    `json:"on_hold"`
	OnHoldDurationSec int64   `json:"on_hold_duration_sec"`
	MaxDevices        int     `json:"max_devices"`
	Enabled           *bool   `json:"enabled"`
	RemoteBinding     *struct {
		NodePanelID     int64  `json:"node_panel_id"`
		RemoteInboundID string `json:"remote_inbound_id"`
	} `json:"remote_binding"`
}

func (h *Handler) checkResellerQuota(ctx context.Context, admin *models.Admin, inb *models.Inbound) error {
	if admin.ExpiresAt != nil && time.Now().UTC().After(*admin.ExpiresAt) {
		return errors.New("reseller account has expired")
	}
	if admin.TrafficLimitBytes > 0 && admin.TrafficUsedBytes >= admin.TrafficLimitBytes {
		return errors.New("reseller traffic quota exhausted")
	}
	if !admin.Permissions.CanCreateClient {
		return errors.New("reseller cannot create clients")
	}
	if admin.MaxClients > 0 {
		count, err := h.deps.Store.CountAdminActiveClients(ctx, admin.ID)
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

func (h *Handler) canUseRemotePanel(ctx context.Context, p *principal) bool {
	if p == nil || p.admin == nil || !p.isSuper() {
		return false
	}
	fresh, err := h.deps.Store.GetAdminByID(ctx, p.admin.ID)
	if err != nil || !fresh.Enabled || fresh.Role != models.RoleSuperAdmin {
		return false
	}
	return true
}

func (h *Handler) handleCreateClient(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	var req createClientBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.RemoteBinding != nil && (req.RemoteBinding.NodePanelID > 0 || strings.TrimSpace(req.RemoteBinding.RemoteInboundID) != "") {
		if !h.canUseRemotePanel(ctx, p) {
			writeError(w, http.StatusForbidden, "forbidden", "remote node panel access requires super admin privileges")
			return
		}
	}
	req.Name = cleanPublicClientName(req.Name)
	if req.Name == "" {
		req.Name = cleanPublicClientName(req.EmailOrName)
	}
	if len(req.Name) > 128 || len(req.Note) > 1024 || len(req.InboundIDs) > 100 {
		writeError(w, http.StatusBadRequest, "invalid_body", "name, note, or inbound_ids is too large")
		return
	}
	if req.GroupID != nil && *req.GroupID < 0 {
		writeError(w, http.StatusBadRequest, "invalid_body", "group_id must be positive")
		return
	}
	if req.OnHoldDurationSec < 0 || req.OnHoldDurationSec > 3153600000 {
		writeError(w, http.StatusBadRequest, "invalid_body", "on_hold_duration_sec is out of range")
		return
	}
	targetInboundIDs := make([]int64, 0, len(req.InboundIDs)+1)
	seenInb := make(map[int64]bool)
	if req.InboundID > 0 {
		seenInb[req.InboundID] = true
		targetInboundIDs = append(targetInboundIDs, req.InboundID)
	}
	for _, id := range req.InboundIDs {
		if id > 0 && !seenInb[id] {
			seenInb[id] = true
			targetInboundIDs = append(targetInboundIDs, id)
		}
	}
	if len(targetInboundIDs) == 0 || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_body", "inbound_id (or inbound_ids) and name are required")
		return
	}
	inboundsList := make([]*models.Inbound, 0, len(targetInboundIDs))
	for _, inbID := range targetInboundIDs {
		inb, err := h.deps.Store.GetInboundByID(ctx, inbID)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		if !p.allowsInbound(inb) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		if !p.isSuper() {
			if err := h.checkResellerQuota(ctx, p.admin, inb); err != nil {
				writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
				return
			}
		}
		inboundsList = append(inboundsList, inb)
	}
	inb := inboundsList[0]
	if req.GroupID != nil && *req.GroupID > 0 {
		group, err := h.deps.Store.GetClientGroupByID(ctx, *req.GroupID)
		if err != nil || (!p.isSuper() && (group.AdminID == nil || *group.AdminID != p.admin.ID)) {
			writeError(w, http.StatusBadRequest, "invalid_body", "client group not found")
			return
		}
	}
	if req.TrafficLimitBytes < 0 {
		writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
		return
	}
	if req.MaxDevices < 0 || req.MaxDevices > 10 {
		writeError(w, http.StatusBadRequest, "invalid_body", "max_devices must be between 1 and 10")
		return
	}
	maxDevices := req.MaxDevices
	if maxDevices == 0 {
		maxDevices = 1
	}
	var expiry *time.Time
	if !req.OnHold && strings.TrimSpace(req.ExpiryTime) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiryTime))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", "expiry_time must be RFC3339")
			return
		}
		utc := t.UTC()
		expiry = &utc
	}
	if err := checkPrincipalClientExpiry(p, expiry, req.OnHold, req.OnHoldDurationSec, nil); err != nil {
		writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
		return
	}
	if h.deps.GenerateClientConfig == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "client generation is unavailable")
		return
	}
	existing, err := h.deps.Store.ListClients(ctx, database.ClientFilter{InboundID: inb.ID})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load existing clients")
		return
	}
	cfgJSON, err := h.deps.GenerateClientConfig(inb, req.Name, maxDevices, existing)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate client credentials")
		return
	}
	extraConfigs := make([]string, 0, len(inboundsList)-1)
	for _, extraInb := range inboundsList[1:] {
		extraExisting, listErr := h.deps.Store.ListClients(ctx, database.ClientFilter{InboundID: extraInb.ID})
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to load existing clients")
			return
		}
		extraCfg, genErr := h.deps.GenerateClientConfig(extraInb, req.Name, maxDevices, extraExisting)
		if genErr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate client credentials")
			return
		}
		extraConfigs = append(extraConfigs, extraCfg)
	}
	token, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate subscription token")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := h.deps.Store.CreateClientWithQuotaCheck(ctx, p.admin.ID, !p.isSuper(), &models.Client{
		AdminID:           p.admin.ID,
		InboundID:         inb.ID,
		GroupID:           req.GroupID,
		Note:              strings.TrimSpace(req.Note),
		EmailOrName:       req.Name,
		SubToken:          token,
		ConfigJSON:        cfgJSON,
		TrafficLimitBytes: req.TrafficLimitBytes,
		ExpiryTime:        expiry,
		OnHold:            req.OnHold,
		OnHoldDurationSec: req.OnHoldDurationSec,
		MaxDevices:        maxDevices,
		Enabled:           enabled,
	})
	if err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create client")
		return
	}
	syncedNodes := map[int64]bool{inb.NodeID: true}
	for idx, extraInb := range inboundsList[1:] {
		if _, uErr := h.deps.Store.UpsertClientInbound(ctx, &models.ClientInbound{
			ClientID:   id,
			InboundID:  extraInb.ID,
			ConfigJSON: extraConfigs[idx],
			Enabled:    enabled,
		}); uErr != nil {
			_ = h.deps.Store.SoftDeleteClient(ctx, id)
			if h.deps.PushSync != nil {
				for nodeID := range syncedNodes {
					h.deps.PushSync(ctx, nodeID)
				}
				h.deps.PushSync(ctx, extraInb.NodeID)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to attach all requested inbounds")
			return
		}
		syncedNodes[extraInb.NodeID] = true
	}
	created, err := h.deps.Store.GetClientByID(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load created client")
		return
	}
	if h.deps.PushSync != nil {
		for nid := range syncedNodes {
			h.deps.PushSync(ctx, nid)
		}
	}

	response := map[string]any{"client": h.toClientView(ctx, created)}
	if req.RemoteBinding != nil && req.RemoteBinding.NodePanelID > 0 {
		if !h.canUseRemotePanel(ctx, p) {
			writeError(w, http.StatusForbidden, "forbidden", "remote node panel access requires super admin privileges")
			return
		} else if h.deps.BindRemote == nil {
			response["remote_binding_error"] = "remote binding is unavailable"
		} else if err := h.deps.BindRemote(ctx, p.admin, created.ID, req.RemoteBinding.NodePanelID, req.RemoteBinding.RemoteInboundID, req.Name, req.TrafficLimitBytes, expiry, maxDevices); err != nil {
			response["remote_binding_error"] = err.Error()
		} else {
			response["remote_binding"] = "linked"
		}
	}
	h.deps.Events.Publish(events.Event{
		Type:    events.ClientCreated,
		Key:     fmt.Sprintf("client-%d", created.ID),
		Title:   "Client created",
		Message: fmt.Sprintf("Client %s created via API", created.EmailOrName),
		Data:    map[string]any{"client_id": created.ID, "name": created.EmailOrName, "admin_id": p.admin.ID, "inbound_id": inb.ID},
	})
	writeJSON(w, http.StatusCreated, response)
}

type updateClientBody struct {
	Name              *string `json:"name"`
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes"`
	ExpiryTime        *string `json:"expiry_time"`
	OnHold            *bool   `json:"on_hold"`
	OnHoldDurationSec *int64  `json:"on_hold_duration_sec"`
	MaxDevices        *int    `json:"max_devices"`
	Enabled           *bool   `json:"enabled"`
}

func (h *Handler) requireClientPermission(w http.ResponseWriter, p *principal, edit bool, del bool) bool {
	if p.isSuper() {
		return true
	}
	if del && !p.admin.Permissions.CanDeleteClient {
		writeError(w, http.StatusForbidden, "forbidden", "reseller cannot delete clients")
		return false
	}
	if edit && !p.admin.Permissions.CanEditClient {
		writeError(w, http.StatusForbidden, "forbidden", "reseller cannot edit clients")
		return false
	}
	return true
}

func (h *Handler) resellerActive(w http.ResponseWriter, p *principal) bool {
	if p.isSuper() {
		return true
	}
	if p.admin.ExpiresAt != nil && time.Now().UTC().After(*p.admin.ExpiresAt) {
		writeError(w, http.StatusForbidden, "quota_exceeded", "reseller account has expired")
		return false
	}
	if p.admin.TrafficLimitBytes > 0 && p.admin.TrafficUsedBytes >= p.admin.TrafficLimitBytes {
		writeError(w, http.StatusForbidden, "quota_exceeded", "reseller traffic quota exhausted")
		return false
	}
	return true
}

func (h *Handler) handleUpdateClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	var req updateClientBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.Name != nil {
		name := cleanPublicClientName(*req.Name)
		if name == "" || len(name) > 128 {
			writeError(w, http.StatusBadRequest, "invalid_body", "name must be 1 to 128 characters")
			return
		}
		c.EmailOrName = name
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
			return
		}
		c.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.ExpiryTime != nil {
		raw := strings.TrimSpace(*req.ExpiryTime)
		if raw == "" {
			c.ExpiryTime = nil
		} else {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_body", "expiry_time must be RFC3339")
				return
			}
			utc := t.UTC()
			if !p.isSuper() && p.admin.ExpiresAt != nil && utc.After(*p.admin.ExpiresAt) {
				writeError(w, http.StatusForbidden, "quota_exceeded", "client expiry exceeds the reseller expiry limit")
				return
			}
			c.ExpiryTime = &utc
		}
	}
	if req.OnHold != nil {
		c.OnHold = *req.OnHold
	}
	if req.OnHoldDurationSec != nil {
		if *req.OnHoldDurationSec < 0 || *req.OnHoldDurationSec > 3153600000 {
			writeError(w, http.StatusBadRequest, "invalid_body", "on_hold_duration_sec is out of range")
			return
		}
		c.OnHoldDurationSec = *req.OnHoldDurationSec
	}
	if req.MaxDevices != nil {
		if *req.MaxDevices < 1 || *req.MaxDevices > 10 {
			writeError(w, http.StatusBadRequest, "invalid_body", "max_devices must be between 1 and 10")
			return
		}
		c.MaxDevices = *req.MaxDevices
	}
	if req.Enabled != nil {
		if *req.Enabled && !h.resellerActive(w, p) {
			return
		}
		c.Enabled = *req.Enabled
	}
	if err := checkPrincipalClientExpiry(p, c.ExpiryTime, c.OnHold, c.OnHoldDurationSec, c.FirstConnectedAt); err != nil {
		writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
		return
	}
	if err := h.deps.Store.UpdateClientWithQuotaCheck(r.Context(), c, !p.isSuper()); err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to update client")
		return
	}
	updated, err := h.deps.Store.GetClientByID(r.Context(), c.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reload client")
		return
	}
	h.pushSyncForClient(r.Context(), updated.ID, updated.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(r.Context(), updated)})
}

type renewClientBody struct {
	AddTrafficBytes   int64   `json:"add_traffic_bytes"`
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes"`
	AddDays           int     `json:"add_days"`
	ExpiryTime        *string `json:"expiry_time"`
	ResetTraffic      bool    `json:"reset_traffic"`
	Enabled           *bool   `json:"enabled"`
}

func (h *Handler) handleRenewClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	var req renewClientBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.AddTrafficBytes < 0 || req.AddDays < 0 || req.AddDays > 36500 {
		writeError(w, http.StatusBadRequest, "invalid_body", "add_traffic_bytes and add_days are out of range")
		return
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
			return
		}
		c.TrafficLimitBytes = *req.TrafficLimitBytes
	} else if req.AddTrafficBytes > 0 {
		if c.TrafficLimitBytes > math.MaxInt64-req.AddTrafficBytes {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic limit would overflow")
			return
		}
		if c.TrafficLimitBytes > 0 {
			c.TrafficLimitBytes += req.AddTrafficBytes
		} else {
			c.TrafficLimitBytes = req.AddTrafficBytes
		}
	}
	now := time.Now().UTC()
	if req.ExpiryTime != nil {
		raw := strings.TrimSpace(*req.ExpiryTime)
		if raw == "" {
			c.ExpiryTime = nil
		} else {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_body", "expiry_time must be RFC3339")
				return
			}
			utc := t.UTC()
			if !p.isSuper() && p.admin.ExpiresAt != nil && utc.After(*p.admin.ExpiresAt) {
				writeError(w, http.StatusForbidden, "quota_exceeded", "client expiry exceeds the reseller expiry limit")
				return
			}
			c.ExpiryTime = &utc
		}
	} else if req.AddDays > 0 {
		if c.OnHold && c.FirstConnectedAt == nil {
			addSec := int64(req.AddDays) * 86400
			if c.OnHoldDurationSec < 0 || c.OnHoldDurationSec > 3153600000-addSec {
				writeError(w, http.StatusBadRequest, "invalid_body", "on-hold duration would overflow")
				return
			}
			c.OnHoldDurationSec += addSec
		} else {
			base := now
			if c.ExpiryTime != nil && c.ExpiryTime.After(now) {
				base = *c.ExpiryTime
			}
			next := base.Add(time.Duration(req.AddDays) * 24 * time.Hour)
			if !p.isSuper() && p.admin.ExpiresAt != nil && next.After(*p.admin.ExpiresAt) {
				writeError(w, http.StatusForbidden, "quota_exceeded", "client expiry exceeds the reseller expiry limit")
				return
			}
			c.ExpiryTime = &next
		}
	}
	if req.Enabled != nil {
		if *req.Enabled && !h.resellerActive(w, p) {
			return
		}
		c.Enabled = *req.Enabled
	} else if !c.Enabled {
		if !h.resellerActive(w, p) {
			return
		}
		c.Enabled = true
	}
	if err := checkPrincipalClientExpiry(p, c.ExpiryTime, c.OnHold, c.OnHoldDurationSec, c.FirstConnectedAt); err != nil {
		writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
		return
	}
	ctx := r.Context()
	if req.ResetTraffic {
		if err := h.deps.Store.ResetClientTrafficWithQuotaCheck(ctx, c.ID, !p.isSuper()); err != nil {
			if errors.Is(err, database.ErrQuotaExceeded) {
				writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to reset traffic")
			return
		}
	}
	if err := h.deps.Store.UpdateClientWithQuotaCheck(ctx, c, !p.isSuper()); err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to renew client")
		return
	}
	updated, err := h.deps.Store.GetClientByID(ctx, c.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reload client")
		return
	}
	h.pushSyncForClient(ctx, updated.ID, updated.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"client": h.toClientView(ctx, updated)})
}

func (h *Handler) handleResetTraffic(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	if err := h.deps.Store.ResetClientTrafficWithQuotaCheck(r.Context(), c.ID, !p.isSuper()); err != nil {
		if errors.Is(err, database.ErrQuotaExceeded) {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reset traffic")
		return
	}
	h.pushSyncForClient(r.Context(), c.ID, c.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (h *Handler) handleToggleClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, true, false) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	next := !c.Enabled
	if next && !h.resellerActive(w, p) {
		return
	}
	if next {
		if err := checkPrincipalClientExpiry(p, c.ExpiryTime, c.OnHold, c.OnHoldDurationSec, c.FirstConnectedAt); err != nil {
			writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
			return
		}
	}
	if err := h.deps.Store.SetClientEnabled(r.Context(), c.ID, next); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to toggle client")
		return
	}
	h.pushSyncForClient(r.Context(), c.ID, c.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": next})
}

func (h *Handler) handleDeleteClient(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireClientPermission(w, p, false, true) {
		return
	}
	c, ok := h.loadOwnedClient(w, r, p)
	if !ok {
		return
	}
	if err := h.deps.Store.SoftDeleteClient(r.Context(), c.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to delete client")
		return
	}
	h.pushSyncForClient(r.Context(), c.ID, c.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (h *Handler) requireSuper(w http.ResponseWriter, p *principal) bool {
	if !p.isSuper() {
		writeError(w, http.StatusForbidden, "super_admin_required", "this endpoint requires an API key owned by the super admin")
		return false
	}
	return true
}

func (h *Handler) handleListAdmins(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	admins, err := h.deps.Store.ListAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list admins")
		return
	}
	page, meta, ok := paginateList(w, r, admins)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, mergePagination(map[string]any{"admins": page}, meta))
}

type createAdminBody struct {
	Username          string                  `json:"username"`
	Password          string                  `json:"password"`
	CustomPath        string                  `json:"custom_path"`
	Permissions       models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes int64                   `json:"traffic_limit_bytes"`
	MaxClients        int64                   `json:"max_clients"`
	ExpiresAt         *string                 `json:"expires_at"`
	Enabled           *bool                   `json:"enabled"`
}

func parseExpiry(raw *string) (*time.Time, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(*raw))
	if err != nil {
		return nil, errors.New("expires_at must be RFC3339")
	}
	utc := t.UTC()
	return &utc, nil
}

func (h *Handler) handleCreateAdmin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	var req createAdminBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	username := strings.TrimSpace(req.Username)
	if len(username) < 3 || len(username) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_body", "username must be between 3 and 64 characters")
		return
	}
	customPath, err := config.NormalizeCustomPath(req.CustomPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if req.TrafficLimitBytes < 0 || req.MaxClients < 0 {
		writeError(w, http.StatusBadRequest, "invalid_body", "quota limits must be 0 (unlimited) or positive")
		return
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	expiry, err := parseExpiry(req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Permissions.AllowedNodes == nil {
		req.Permissions.AllowedNodes = []int64{}
	}
	if req.Permissions.AllowedInbounds == nil {
		req.Permissions.AllowedInbounds = []int64{}
	}
	id, err := h.deps.Store.CreateAdmin(r.Context(), &models.Admin{
		Username:          username,
		PasswordHash:      hash,
		Role:              models.RoleReseller,
		CustomPath:        customPath,
		Permissions:       req.Permissions,
		TrafficLimitBytes: req.TrafficLimitBytes,
		MaxClients:        req.MaxClients,
		ExpiresAt:         expiry,
		Enabled:           enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "conflict", "username or custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create admin")
		return
	}
	created, err := h.deps.Store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load created admin")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"admin": created})
}

type updateAdminBody struct {
	CustomPath        *string                  `json:"custom_path"`
	Permissions       *models.AdminPermissions `json:"permissions"`
	TrafficLimitBytes *int64                   `json:"traffic_limit_bytes"`
	MaxClients        *int64                   `json:"max_clients"`
	ExpiresAt         *string                  `json:"expires_at"`
	Enabled           *bool                    `json:"enabled"`
	Password          *string                  `json:"password"`
}

func (h *Handler) handleUpdateAdmin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !h.requireSuper(w, p) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid admin id")
		return
	}
	admin, err := h.deps.Store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "admin not found")
		return
	}
	if admin.Role == models.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "the super admin cannot be modified through the API")
		return
	}
	var req updateAdminBody
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return
	}
	if req.CustomPath != nil {
		cp, err := config.NormalizeCustomPath(*req.CustomPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		admin.CustomPath = cp
	}
	if req.Permissions != nil {
		admin.Permissions = *req.Permissions
		if admin.Permissions.AllowedNodes == nil {
			admin.Permissions.AllowedNodes = []int64{}
		}
		if admin.Permissions.AllowedInbounds == nil {
			admin.Permissions.AllowedInbounds = []int64{}
		}
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "traffic_limit_bytes must be 0 or positive")
			return
		}
		admin.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.MaxClients != nil {
		if *req.MaxClients < 0 {
			writeError(w, http.StatusBadRequest, "invalid_body", "max_clients must be 0 or positive")
			return
		}
		admin.MaxClients = *req.MaxClients
	}
	if req.ExpiresAt != nil {
		expiry, err := parseExpiry(req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		admin.ExpiresAt = expiry
	}
	if req.Enabled != nil {
		admin.Enabled = *req.Enabled
	}
	var passwordHash string
	if req.Password != nil {
		if *req.Password == "" {
			writeError(w, http.StatusBadRequest, "invalid_body", "password must not be empty")
			return
		}
		hash, err := crypto.HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		passwordHash = hash
	}
	if err := h.deps.Store.UpdateAdmin(r.Context(), admin); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "conflict", "custom path already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to update admin")
		return
	}
	if passwordHash != "" {
		if err := h.deps.Store.UpdateAdminPassword(r.Context(), admin.ID, passwordHash); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to update password")
			return
		}
	}
	updated, err := h.deps.Store.GetAdminByID(r.Context(), admin.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reload admin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admin": updated})
}

var _ = url.QueryEscape
