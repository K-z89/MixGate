package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/vpnproviders"
)

type vpnProviderAccountRequest struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Secret   string `json:"secret"`
}

type vpnProviderCatalogRequest struct {
	AccountID   flexInt64 `json:"account_id"`
	Secret      string    `json:"secret"`
	SaveAccount bool      `json:"save_account"`
	AccountName string    `json:"account_name"`
}

type vpnProviderOutboundsRequest struct {
	NodeID      flexInt64 `json:"node_id"`
	AccountID   flexInt64 `json:"account_id"`
	Secret      string    `json:"secret"`
	SaveAccount bool      `json:"save_account"`
	AccountName string    `json:"account_name"`
	ServerIDs   []string  `json:"server_ids"`
}

type outboundImportPreviewJSONRequest struct {
	Provider string `json:"provider"`
	Filename string `json:"filename"`
	Content  string `json:"content"`
}

type outboundImportJSONRequest struct {
	Provider        string    `json:"provider"`
	NodeID          flexInt64 `json:"node_id"`
	SelectedIndexes []int     `json:"selected_indexes"`
	Filename        string    `json:"filename"`
	Content         string    `json:"content"`
}

type outboundImportInput struct {
	provider        string
	nodeID          int64
	selectedIndexes []int
	hasSelection    bool
	filename        string
	data            []byte
}

var (
	sharedVPNProvidersClientMu sync.Mutex
	sharedVPNProvidersClient   *vpnproviders.Client
	vpnProvidersClientOverride *vpnproviders.Client
)

func setVPNProvidersClientOverride(client *vpnproviders.Client) {
	sharedVPNProvidersClientMu.Lock()
	defer sharedVPNProvidersClientMu.Unlock()
	vpnProvidersClientOverride = client
}

func (s *Server) vpnProvidersClient() *vpnproviders.Client {
	sharedVPNProvidersClientMu.Lock()
	defer sharedVPNProvidersClientMu.Unlock()
	if vpnProvidersClientOverride != nil {
		return vpnProvidersClientOverride
	}
	if s.allowLoopbackForTest {
		return vpnproviders.NewClient(vpnproviders.ClientOptions{
			NetsecOptions: s.netsecOptions(),
			Timeout:       20 * time.Second,
		})
	}
	if sharedVPNProvidersClient == nil {
		sharedVPNProvidersClient = vpnproviders.NewClient(vpnproviders.ClientOptions{
			NetsecOptions: s.netsecOptions(),
			Timeout:       20 * time.Second,
		})
	}
	return sharedVPNProvidersClient
}

func redactOutboundForResponse(outbound *models.Outbound) models.Outbound {
	redacted := *outbound
	redacted.SettingsJSON = RedactOutboundSettingsJSON(outbound.SettingsJSON)
	redacted.SettingsEnc = ""
	return redacted
}

func (s *Server) handleListVPNProviders(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	accounts := []models.VPNProviderAccount{}
	if admin.Role == models.RoleSuperAdmin {
		var err error
		accounts, err = s.store.ListVPNProviderAccounts(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load vpn provider accounts")
			return
		}
	}
	if accounts == nil {
		accounts = []models.VPNProviderAccount{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": vpnproviders.Providers(),
		"accounts":  accounts,
	})
}

func (s *Server) handleCreateVPNProviderAccount(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "saved vpn provider accounts require super admin privileges")
		return
	}
	var req vpnProviderAccountRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vpn provider account payload")
		return
	}
	provider, ok := vpnproviders.LookupProvider(req.Provider)
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown vpn provider")
		return
	}
	if provider.Kind != vpnproviders.KindLiveAPI {
		writeError(w, http.StatusBadRequest, "provider accounts are only available for live API providers; import a wireguard configuration instead")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name must be 128 characters or fewer")
		return
	}
	secret := strings.TrimSpace(req.Secret)
	if name == "" || secret == "" {
		writeError(w, http.StatusBadRequest, "name and secret are required")
		return
	}
	if err := vpnproviders.ValidateSecretFormat(provider.ID, secret); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	account, err := s.store.CreateVPNProviderAccount(r.Context(), provider.ID, name, secret)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "a vpn provider account with this name already exists for the provider")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create vpn provider account")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"account": account})
}

func (s *Server) handleDeleteVPNProviderAccount(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		writeError(w, http.StatusForbidden, "saved vpn provider accounts require super admin privileges")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid vpn provider account id")
		return
	}
	if err := s.store.DeleteVPNProviderAccount(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vpn provider account not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete vpn provider account")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) resolveVPNProviderSecret(ctx context.Context, provider string, accountID int64, secret string) (string, *models.VPNProviderAccount, int, string) {
	if accountID > 0 {
		storedSecret, account, err := s.store.GetVPNProviderAccountSecret(ctx, accountID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return "", nil, http.StatusNotFound, "vpn provider account not found"
			}
			return "", nil, http.StatusInternalServerError, "failed to load vpn provider account"
		}
		if account.Provider != provider {
			return "", nil, http.StatusBadRequest, "vpn provider account does not belong to this provider"
		}
		return storedSecret, account, 0, ""
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", nil, http.StatusBadRequest, "account_id or secret is required"
	}
	return secret, nil, 0, ""
}

func (s *Server) maybeSaveVPNProviderAccount(ctx context.Context, provider, secret string, saveAccount bool, accountName string, existing *models.VPNProviderAccount) (*models.VPNProviderAccount, int, string) {
	if existing != nil || !saveAccount {
		return existing, 0, ""
	}
	name := strings.TrimSpace(accountName)
	if name == "" {
		if providerInfo, ok := vpnproviders.LookupProvider(provider); ok {
			name = providerInfo.Name
		} else {
			name = provider
		}
	}
	account, err := s.store.CreateVPNProviderAccount(ctx, provider, name, secret)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, http.StatusConflict, "a vpn provider account with this name already exists for the provider"
		}
		return nil, http.StatusInternalServerError, "failed to save vpn provider account"
	}
	return account, 0, ""
}

func (s *Server) handleVPNProviderCatalog(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	provider, ok := vpnproviders.LookupProvider(r.PathValue("provider"))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown vpn provider")
		return
	}
	if provider.Kind != vpnproviders.KindLiveAPI {
		writeError(w, http.StatusBadRequest, "provider does not offer a live server catalog; import a wireguard configuration instead")
		return
	}
	var req vpnProviderCatalogRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid catalog payload")
			return
		}
	}

	if admin.Role != models.RoleSuperAdmin && (int64(req.AccountID) > 0 || req.SaveAccount) {
		writeError(w, http.StatusForbidden, "saved vpn provider accounts require super admin privileges")
		return
	}
	var account *models.VPNProviderAccount
	secret := ""
	if int64(req.AccountID) > 0 || strings.TrimSpace(req.Secret) != "" || req.SaveAccount {
		resolvedSecret, resolvedAccount, status, message := s.resolveVPNProviderSecret(r.Context(), provider.ID, int64(req.AccountID), req.Secret)
		if status != 0 {
			writeError(w, status, message)
			return
		}
		secret = resolvedSecret
		account = resolvedAccount
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if secret != "" {
		if err := s.vpnProvidersClient().ValidateSecret(ctx, provider.ID, secret); err != nil {
			writeError(w, http.StatusBadGateway, "provider credentials rejected: "+err.Error())
			return
		}
	}
	if secret != "" {
		savedAccount, status, message := s.maybeSaveVPNProviderAccount(r.Context(), provider.ID, secret, req.SaveAccount, req.AccountName, account)
		if status != 0 {
			writeError(w, status, message)
			return
		}
		account = savedAccount
	}
	servers, err := s.vpnProvidersClient().Catalog(ctx, provider.ID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to load provider catalog: "+err.Error())
		return
	}
	payload := map[string]any{"servers": servers}
	if account != nil {
		payload["account"] = account
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) verifyOutboundTargetNode(w http.ResponseWriter, r *http.Request, admin *models.Admin, nodeID int64) bool {
	if nodeID <= 0 {
		writeError(w, http.StatusBadRequest, "node_id is required")
		return false
	}
	node, err := s.store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target node not found")
			return false
		}
		writeError(w, http.StatusInternalServerError, "failed to verify target node")
		return false
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran tunnel relay (mixel) servers cannot host outbounds")
		return false
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, nodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return false
	}
	return true
}

func (s *Server) existingOutboundTags(ctx context.Context, nodeID int64) (map[string]bool, error) {
	existing, err := s.store.ListOutbounds(ctx, nodeID, "")
	if err != nil {
		return nil, err
	}
	taken := make(map[string]bool, len(existing))
	for _, outbound := range existing {
		taken[outbound.Tag] = true
	}
	return taken, nil
}

func (s *Server) createWireGuardOutbound(ctx context.Context, nodeID int64, tag string, settings vpnproviders.WireGuardSettings) (*models.Outbound, error) {
	settings.MTU = vpnproviders.NormalizeMTU(settings.MTU)
	settings.LocalAddresses = vpnproviders.IPv4SafeAddresses(settings.LocalAddresses)
	encoded, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	return s.store.CreateOutbound(ctx, &models.Outbound{
		NodeID:       nodeID,
		Tag:          tag,
		Protocol:     "wireguard",
		SettingsJSON: string(encoded),
		Enabled:      true,
	})
}

func (s *Server) handleCreateVPNProviderOutbounds(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	provider, ok := vpnproviders.LookupProvider(r.PathValue("provider"))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown vpn provider")
		return
	}
	if provider.Kind != vpnproviders.KindLiveAPI {
		writeError(w, http.StatusBadRequest, "provider does not offer a live server catalog; import a wireguard configuration instead")
		return
	}
	var req vpnProviderOutboundsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid provider outbounds payload")
		return
	}
	nodeID := int64(req.NodeID)
	if !s.verifyOutboundTargetNode(w, r, admin, nodeID) {
		return
	}
	serverIDs := make([]string, 0, len(req.ServerIDs))
	seenServerIDs := make(map[string]bool)
	for _, raw := range req.ServerIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seenServerIDs[id] {
			continue
		}
		seenServerIDs[id] = true
		serverIDs = append(serverIDs, id)
	}
	if len(serverIDs) == 0 {
		writeError(w, http.StatusBadRequest, "server_ids must contain at least one server")
		return
	}
	if len(serverIDs) > 200 {
		writeError(w, http.StatusBadRequest, "server_ids must contain at most 200 servers per batch")
		return
	}

	if admin.Role != models.RoleSuperAdmin && (int64(req.AccountID) > 0 || req.SaveAccount) {
		writeError(w, http.StatusForbidden, "saved vpn provider accounts require super admin privileges")
		return
	}
	secret, account, status, message := s.resolveVPNProviderSecret(r.Context(), provider.ID, int64(req.AccountID), req.Secret)
	if status != 0 {
		writeError(w, status, message)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	client := s.vpnProvidersClient()
	servers, err := client.Catalog(ctx, provider.ID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to load provider catalog: "+err.Error())
		return
	}
	serversByID := make(map[string]vpnproviders.CatalogServer, len(servers))
	for _, server := range servers {
		serversByID[server.ID] = server
	}
	selected := make([]vpnproviders.CatalogServer, 0, len(serverIDs))
	itemErrors := make([]map[string]any, 0)
	for _, id := range serverIDs {
		server, exists := serversByID[id]
		if !exists {
			itemErrors = append(itemErrors, map[string]any{"server_id": id, "error": "server not found in provider catalog"})
			continue
		}
		selected = append(selected, server)
	}
	if len(selected) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"created": []models.Outbound{},
			"errors":  itemErrors,
			"count":   0,
		})
		return
	}

	privateKey, localAddresses, err := client.ResolveCredentials(ctx, provider.ID, secret)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to resolve provider credentials: "+err.Error())
		return
	}
	savedAccount, status, message := s.maybeSaveVPNProviderAccount(r.Context(), provider.ID, secret, req.SaveAccount, req.AccountName, account)
	if status != 0 {
		writeError(w, status, message)
		return
	}
	account = savedAccount
	taken, err := s.existingOutboundTags(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing outbounds")
		return
	}

	created := make([]models.Outbound, 0, len(selected))
	for _, server := range selected {
		settings := vpnproviders.WireGuardSettings{
			SecretKey:      privateKey,
			PublicKey:      server.PublicKey,
			Endpoint:       server.Endpoint,
			LocalAddresses: localAddresses,
			MTU:            vpnproviders.DefaultMTU,
			Provider:       provider.ID,
			CountryCode:    server.CountryCode,
			CountryName:    server.CountryName,
			City:           server.City,
			Source:         vpnproviders.SourceLiveAPI,
		}
		tag := vpnproviders.DedupeTag(server.Tag, taken)
		outbound, err := s.createWireGuardOutbound(r.Context(), nodeID, tag, settings)
		if err != nil {
			itemErrors = append(itemErrors, map[string]any{"server_id": server.ID, "error": "failed to create outbound"})
			continue
		}
		created = append(created, redactOutboundForResponse(outbound))
	}
	if len(created) > 0 {
		s.pushNodeSync(r.Context(), nodeID)
	}
	payload := map[string]any{
		"created": created,
		"errors":  itemErrors,
		"count":   len(created),
	}
	if account != nil {
		payload["account"] = account
	}
	writeJSON(w, http.StatusCreated, payload)
}

func (s *Server) readOutboundImportInput(w http.ResponseWriter, r *http.Request, requireNode bool) (*outboundImportInput, bool) {
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(contentType, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, vpnproviders.MaxImportUploadBytes+(1<<20))
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, "import upload exceeds the 10 MiB limit")
				return nil, false
			}
			writeError(w, http.StatusBadRequest, "invalid multipart import payload")
			return nil, false
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "multipart import requires a file field")
			return nil, false
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, vpnproviders.MaxImportUploadBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read import file")
			return nil, false
		}
		if len(data) > vpnproviders.MaxImportUploadBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "import upload exceeds the 10 MiB limit")
			return nil, false
		}
		input := &outboundImportInput{
			provider: strings.TrimSpace(r.FormValue("provider")),
			filename: header.Filename,
			data:     data,
		}
		if raw := strings.TrimSpace(r.FormValue("node_id")); raw != "" {
			nodeID, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || nodeID <= 0 {
				writeError(w, http.StatusBadRequest, "invalid node_id")
				return nil, false
			}
			input.nodeID = nodeID
		}
		if raw := strings.TrimSpace(r.FormValue("selected_indexes")); raw != "" {
			var indexes []int
			if err := json.Unmarshal([]byte(raw), &indexes); err != nil {
				writeError(w, http.StatusBadRequest, "selected_indexes must be a JSON array of indexes")
				return nil, false
			}
			input.selectedIndexes = indexes
			input.hasSelection = true
		}
		if requireNode && input.nodeID <= 0 {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return nil, false
		}
		return input, true
	}

	if requireNode {
		var req outboundImportJSONRequest
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid import payload")
			return nil, false
		}
		if int64(req.NodeID) <= 0 {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return nil, false
		}
		return &outboundImportInput{
			provider:        strings.TrimSpace(req.Provider),
			nodeID:          int64(req.NodeID),
			selectedIndexes: req.SelectedIndexes,
			hasSelection:    req.SelectedIndexes != nil,
			filename:        strings.TrimSpace(req.Filename),
			data:            []byte(req.Content),
		}, true
	}
	var req outboundImportPreviewJSONRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid import preview payload")
		return nil, false
	}
	return &outboundImportInput{
		provider: strings.TrimSpace(req.Provider),
		filename: strings.TrimSpace(req.Filename),
		data:     []byte(req.Content),
	}, true
}

func (s *Server) handlePreviewOutboundImport(w http.ResponseWriter, r *http.Request) {
	if _, ok := middleware.AuthAdminFromContext(r.Context()); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	input, ok := s.readOutboundImportInput(w, r, false)
	if !ok {
		return
	}
	items, err := vpnproviders.ParseImport(input.provider, input.filename, input.data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleImportOutbounds(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	input, ok := s.readOutboundImportInput(w, r, true)
	if !ok {
		return
	}
	if !s.verifyOutboundTargetNode(w, r, admin, input.nodeID) {
		return
	}
	items, err := vpnproviders.ParseImport(input.provider, input.filename, input.data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	selected := make(map[int]bool)
	if input.hasSelection {
		for _, index := range input.selectedIndexes {
			selected[index] = true
		}
	}
	taken, err := s.existingOutboundTags(r.Context(), input.nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing outbounds")
		return
	}
	created := make([]models.Outbound, 0)
	itemErrors := make([]map[string]any, 0)
	for _, item := range items {
		if input.hasSelection && !selected[item.Index] {
			continue
		}
		if !item.Valid {
			itemErrors = append(itemErrors, map[string]any{"index": item.Index, "error": item.Error})
			continue
		}
		tag := vpnproviders.DedupeTag(item.Tag, taken)
		outbound, err := s.createWireGuardOutbound(r.Context(), input.nodeID, tag, item.Settings)
		if err != nil {
			itemErrors = append(itemErrors, map[string]any{"index": item.Index, "error": "failed to create outbound"})
			continue
		}
		created = append(created, redactOutboundForResponse(outbound))
	}
	if input.hasSelection {
		known := make(map[int]bool, len(items))
		for _, item := range items {
			known[item.Index] = true
		}
		for _, index := range input.selectedIndexes {
			if !known[index] {
				itemErrors = append(itemErrors, map[string]any{"index": index, "error": "selected index not found in import"})
			}
		}
	}
	if len(created) > 0 {
		s.pushNodeSync(r.Context(), input.nodeID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"created": created,
		"errors":  itemErrors,
		"count":   len(created),
	})
}
