package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/auth"
	"mixgate/internal/botlauncher"
	"mixgate/internal/config"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
	"mixgate/internal/notify"
	"mixgate/internal/pki"
	"mixgate/internal/publicapi"
	"mixgate/internal/telegrambot"
	"mixgate/internal/tlsmgr"
	"mixgate/internal/version"
)

type Server struct {
	cfg                  *config.Config
	store                *database.Store
	authMgr              *auth.Manager
	limiter              *auth.RateLimiter
	enrollLimiter        *auth.RateLimiter
	webFS                fs.FS
	ca                   *pki.CA
	hub                  *agenthub.Hub
	events               *events.Bus
	hooks                *publicapi.WebhookDispatcher
	tgBot                *telegrambot.Service
	notifySvc            *notify.Service
	tlsMgr               *tlsmgr.Manager
	pubAPI               *publicapi.Handler
	botMgr               *botlauncher.Manager
	startedAt            time.Time
	restartFn            func()
	updateJob            *panelUpdateState
	panelUpdateRunner    func(ctx context.Context, targetVersion string, onStatus func(string, string)) ([]int64, error)
	migCache             *migrationPreviewCache
	relCache             *releaseCacheState
	allowLoopbackForTest bool
	dbResetMu            sync.Mutex
}

func NewServer(cfg *config.Config, store *database.Store, authMgr *auth.Manager, limiter *auth.RateLimiter, webFS fs.FS) *Server {
	if authMgr != nil && store != nil {
		authMgr.SetRevocationChecker(store)
	}
	dataDir := cfg.DataDir
	if strings.TrimSpace(dataDir) == "" {
		dataDir = os.TempDir()
	}
	bus := events.NewBus()
	tg := telegrambot.New(store, version.Version)
	tg.Attach(bus)
	ns := notify.New(store, netsec.Options{DisallowCrossHostRedirects: true})
	ns.Attach(bus)
	tm := tlsmgr.New(store, dataDir)

	srv := &Server{
		cfg:           cfg,
		store:         store,
		authMgr:       authMgr,
		limiter:       limiter,
		enrollLimiter: auth.NewRateLimiter(20, 5*time.Minute, 5*time.Minute),
		webFS:         webFS,
		events:        bus,
		tgBot:         tg,
		notifySvc:     ns,
		tlsMgr:        tm,
		botMgr:        botlauncher.NewManager(botlauncher.Options{}),
		startedAt:     time.Now().UTC(),
		migCache:      newMigrationPreviewCache(),
		relCache:      newReleaseCacheState(),
	}
	srv.initPanelUpdateState()
	srv.pubAPI = publicapi.New(publicapi.Deps{
		Store:                store,
		Config:               cfg,
		Events:               bus,
		GenerateClientConfig: generateClientConfigJSON,
		Export: func(ctx context.Context, client *models.Client) (*publicapi.ExportResult, error) {
			full, err := srv.buildFullClientExport(ctx, client)
			if err != nil {
				return nil, err
			}
			return &publicapi.ExportResult{
				Protocol:   full.Inbound.Protocol,
				Configs:    full.Items,
				PrimaryURI: full.PrimaryURI,
				QRPayload:  full.QRPayload,
			}, nil
		},
		PushSync: func(ctx context.Context, nodeID int64) {
			if srv.hub != nil {
				_ = srv.hub.PushSyncState(ctx, nodeID)
			}
		},
		EnrichOnline: srv.enrichClientOnlineState,
		BindRemote:   srv.bindRemoteClientForPublicAPI,
	})
	return srv
}

func (s *Server) SetControlPlane(ca *pki.CA, hub *agenthub.Hub) {
	s.ca = ca
	s.hub = hub
	if hub != nil {
		hub.SetEventBus(s.events)
		if s.notifySvc != nil {
			hub.SetTrafficDeltaHook(s.notifySvc.RecordClientTrafficDelta)
		}
		s.configureArtifactCache(hub)
	}
}

func (s *Server) SetRestartFunc(fn func()) {
	s.restartFn = fn
}

func (s *Server) EventBus() *events.Bus {
	return s.events
}

func (s *Server) TelegramBot() *telegrambot.Service {
	return s.tgBot
}

func (s *Server) NotifyService() *notify.Service {
	return s.notifySvc
}

func (s *Server) TLSManager() *tlsmgr.Manager {
	return s.tlsMgr
}

func (s *Server) SetAllowLoopbackForTest(allow bool) {
	s.allowLoopbackForTest = allow
	if s.notifySvc != nil {
		s.notifySvc.SetNetsecOptions(s.netsecOptions())
	}
}

func (s *Server) netsecOptions() netsec.Options {
	return netsec.Options{
		AllowLoopbackForTest:       s.allowLoopbackForTest,
		DisallowCrossHostRedirects: true,
	}
}

func (s *Server) EnableWebhooks(workers int) *publicapi.WebhookDispatcher {
	disp := publicapi.NewWebhookDispatcherWithOptions(s.store, workers, s.netsecOptions())
	disp.Attach(s.events)
	s.hooks = disp
	return disp
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/health/ready", s.handleHealthReady)
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/enroll", s.enrollRateLimit(s.handleEnrollAgent))
	mux.HandleFunc("GET /api/bootstrap/node/{token}", s.enrollRateLimit(s.handleBootstrapNode))
	mux.HandleFunc("GET /api/bootstrap/mixel/{token}", s.enrollRateLimit(s.handleBootstrapMixel))

	protected := func(h http.HandlerFunc) http.Handler {
		return middleware.RequireAuth(
			s.store,
			s.authMgr,
			middleware.RequireCSRF(
				middleware.AuditMutations(s.store, http.HandlerFunc(h)),
			),
		)
	}

	withPerm := func(check func(models.AdminPermissions) bool, h http.HandlerFunc) http.Handler {
		return middleware.RequireAuth(
			s.store,
			s.authMgr,
			middleware.RequirePermission(
				check,
				middleware.RequireCSRF(
					middleware.AuditMutations(s.store, http.HandlerFunc(h)),
				),
			),
		)
	}

	superOnly := func(h http.HandlerFunc) http.Handler {
		return middleware.RequireAuth(
			s.store,
			s.authMgr,
			middleware.RequireSuperAdmin(
				middleware.RequireCSRF(
					middleware.AuditMutations(s.store, http.HandlerFunc(h)),
				),
			),
		)
	}

	mux.Handle("POST /api/auth/logout", protected(s.handleLogout))
	mux.Handle("GET /api/auth/me", protected(s.handleMe))
	mux.Handle("POST /api/auth/password", protected(s.handleChangeOwnPassword))
	mux.Handle("POST /api/auth/totp/setup", protected(s.handleTOTPSetup))
	mux.Handle("POST /api/auth/totp/enable", protected(s.handleTOTPEnable))
	mux.Handle("POST /api/auth/totp/disable", protected(s.handleTOTPDisable))

	mux.Handle("GET /api/admins", superOnly(s.handleListAdmins))
	mux.Handle("POST /api/admins", superOnly(s.handleCreateAdmin))
	mux.Handle("PUT /api/admins/{id}", superOnly(s.handleUpdateAdmin))
	mux.Handle("POST /api/admins/{id}/password", superOnly(s.handleResetAdminPassword))
	mux.Handle("DELETE /api/admins/{id}", superOnly(s.handleDeleteAdmin))

	mux.Handle("GET /api/settings", protected(s.handleGetSettings))
	mux.Handle("PUT /api/settings", superOnly(s.handleUpdateSettings))
	mux.Handle("POST /api/settings/nginx/apply", superOnly(s.handleApplyNginxSettings))
	mux.Handle("POST /api/settings/nginx/disable", superOnly(s.handleDisableNginxSettings))
	mux.Handle("PATCH /api/settings/panel-path", superOnly(s.handleUpdatePanelPath))
	mux.Handle("GET /api/settings/sub-template", superOnly(s.handleGetSubTemplate))
	mux.Handle("POST /api/settings/sub-template", superOnly(s.handleUploadSubTemplate))
	mux.Handle("DELETE /api/settings/sub-template", superOnly(s.handleDeleteSubTemplate))
	mux.Handle("GET /api/settings/sub-template/starter", superOnly(s.handleDownloadStarterSubTemplate))
	mux.Handle("GET /api/settings/sub-template/preview", superOnly(s.handlePreviewSubTemplate))
	mux.Handle("POST /api/settings/sub-template/preview", superOnly(s.handlePreviewSubTemplate))
	mux.Handle("GET /api/settings/ssl", superOnly(s.handleGetSSLSettings))
	mux.Handle("GET /api/settings/ssl-status", superOnly(s.handleGetSSLSettings))
	mux.Handle("PUT /api/settings/ssl", superOnly(s.handleUpdateSSLSettings))
	mux.Handle("POST /api/settings/ssl/issue", superOnly(s.handleIssueACMESSL))
	mux.Handle("POST /api/settings/ssl/upload", superOnly(s.handleUploadSSLCert))
	mux.Handle("GET /api/settings/telegram", superOnly(s.handleGetTelegramSettings))
	mux.Handle("PUT /api/settings/telegram", superOnly(s.handleUpdateTelegramSettings))
	mux.Handle("POST /api/settings/telegram/test-report", superOnly(s.handleTelegramTestReport))
	mux.Handle("POST /api/settings/telegram/send-backup", superOnly(s.handleTelegramSendBackup))
	mux.Handle("POST /api/settings/telegram/backup-now", superOnly(s.handleTelegramSendBackup))
	mux.Handle("GET /api/system/releases", superOnly(s.handleGetSystemReleases))
	mux.Handle("POST /api/system/panel-version", superOnly(s.handleChangePanelVersion))
	mux.Handle("GET /api/system/panel-version/status", superOnly(s.handlePanelUpdateStatus))
	mux.Handle("GET /api/system/artifact-cache", superOnly(s.handleListArtifactCache))
	mux.Handle("DELETE /api/system/artifact-cache", superOnly(s.handleClearArtifactCache))
	mux.Handle("GET /api/settings/notifications", superOnly(s.handleListNotifications))
	mux.Handle("GET /api/settings/notifications/config", superOnly(s.handleGetNotifyConfig))
	mux.Handle("PUT /api/settings/notifications/config", superOnly(s.handleUpdateNotifyConfig))
	mux.Handle("POST /api/settings/notifications/test-email", superOnly(s.handleTestEmailNotification))
	mux.Handle("POST /api/settings/notifications/test-discord", superOnly(s.handleTestDiscordNotification))
	mux.Handle("POST /api/settings/geo/update", superOnly(s.handleUpdateGeoFiles))
	mux.Handle("GET /api/settings/backup", superOnly(s.handleGetBackupInfo))
	mux.Handle("PUT /api/settings/backup/passphrase", superOnly(s.handleUpdateBackupPassphrase))
	mux.Handle("GET /api/settings/backup/download", superOnly(s.handleDownloadBackup))
	mux.Handle("POST /api/settings/backup/restore", superOnly(s.handleRestoreBackup))
	mux.Handle("POST /api/settings/restart-panel", superOnly(s.handleRestartPanel))
	mux.Handle("POST /api/settings/database/reset", superOnly(s.handleResetDatabase))
	mux.Handle("GET /api/audit-logs", superOnly(s.handleListAuditLogs))
	mux.Handle("GET /api/audit-logs/export", superOnly(s.handleExportAuditLogs))

	mux.Handle("POST /api/migration/preview", superOnly(s.handleMigrationPreview))
	mux.Handle("POST /api/migration/execute", superOnly(s.handleMigrationExecute))

	mux.Handle("GET /api/bot/status", superOnly(s.handleBotStatus))
	mux.Handle("POST /api/bot/install", superOnly(s.handleBotInstall))
	mux.Handle("PUT /api/bot/config", superOnly(s.handleBotUpdateConfig))
	mux.Handle("POST /api/bot/action", superOnly(s.handleBotAction))
	mux.Handle("GET /api/bot/logs", superOnly(s.handleBotLogs))

	mux.Handle("GET /api/api-keys", superOnly(s.handleListAPIKeys))
	mux.Handle("POST /api/api-keys", superOnly(s.handleCreateAPIKey))
	mux.Handle("PATCH /api/api-keys/{id}", superOnly(s.handleUpdateAPIKey))
	mux.Handle("PUT /api/api-keys/{id}", superOnly(s.handleUpdateAPIKey))
	mux.Handle("DELETE /api/api-keys/{id}", superOnly(s.handleDeleteAPIKey))

	mux.Handle("GET /api/webhooks", superOnly(s.handleListWebhooks))
	mux.Handle("POST /api/webhooks", superOnly(s.handleCreateWebhook))
	mux.Handle("PATCH /api/webhooks/{id}", superOnly(s.handleUpdateWebhook))
	mux.Handle("PUT /api/webhooks/{id}", superOnly(s.handleUpdateWebhook))
	mux.Handle("DELETE /api/webhooks/{id}", superOnly(s.handleDeleteWebhook))
	mux.Handle("POST /api/webhooks/{id}/test", superOnly(s.handleTestWebhook))

	s.pubAPI.Register(mux)

	mux.Handle("GET /api/dashboard/info", withPerm(func(p models.AdminPermissions) bool { return p.CanViewStats }, s.handleDashboardInfo))
	mux.Handle("GET /api/dashboard/stats", withPerm(func(p models.AdminPermissions) bool { return p.CanViewStats }, s.handleDashboardInfo))

	mux.Handle("GET /api/nodes", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageNodes || p.CanViewStats || p.CanManageInbounds || p.CanManageOutbounds || p.CanManageRouting || p.CanCreateClient || len(p.AllowedNodes) > 0
	}, s.handleListNodes))
	mux.Handle("POST /api/nodes/enroll-token", superOnly(s.handleCreateEnrollToken))
	mux.Handle("POST /api/nodes/update-all", superOnly(s.handleUpdateAllNodes))
	mux.Handle("POST /api/nodes/xray-version-all", superOnly(s.handleSetAllNodesXrayVersion))
	mux.Handle("POST /api/nodes/{id}/update", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleUpdateNode))
	mux.Handle("POST /api/nodes/{id}/xray-version", superOnly(s.handleSetNodeXrayVersion))
	mux.Handle("GET /api/nodes/{id}/xray-config", withPerm(func(p models.AdminPermissions) bool {
		return p.CanViewStats || p.CanManageNodes || p.CanManageInbounds
	}, s.handleGetNodeXrayConfig))
	mux.Handle("GET /api/nodes/{id}/xray-metrics", withPerm(func(p models.AdminPermissions) bool {
		return p.CanViewStats || p.CanManageNodes || p.CanManageInbounds
	}, s.handleGetNodeXrayMetrics))
	mux.Handle("POST /api/nodes/{id}/engines/install", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleInstallNodeEngine))
	mux.Handle("POST /api/nodes/{id}/restart-engine", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleRestartNodeEngine))
	mux.Handle("DELETE /api/nodes/{id}", superOnly(s.handleDeleteNode))

	mux.Handle("GET /api/inbounds", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageInbounds || p.CanManageHosts || p.CanManageRouting || p.CanCreateClient || p.CanEditClient || len(p.AllowedInbounds) > 0
	}, s.handleListInbounds))
	mux.Handle("POST /api/inbounds", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleCreateInbound))
	mux.Handle("PATCH /api/inbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleUpdateInbound))
	mux.Handle("PUT /api/inbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleUpdateInbound))
	mux.Handle("DELETE /api/inbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleDeleteInbound))
	mux.Handle("POST /api/inbounds/{id}/clone", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleCloneInbound))
	mux.Handle("POST /api/inbounds/{id}/reset-traffic", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleResetInboundTraffic))
	mux.Handle("POST /api/inbounds/bulk", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleBulkInboundAction))
	mux.Handle("GET /api/inbounds/export-links", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageInbounds || p.CanCreateClient || p.CanEditClient || p.CanViewStats
	}, s.handleExportInboundLinks))
	mux.Handle("POST /api/inbounds/export-links", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageInbounds || p.CanCreateClient || p.CanEditClient || p.CanViewStats
	}, s.handleExportInboundLinks))
	mux.Handle("POST /api/inbounds/keygen", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleKeygen))
	mux.Handle("POST /api/inbounds/probe-reality", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleProbeReality))

	mux.Handle("GET /api/hosts", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleListHosts))
	mux.Handle("POST /api/hosts", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleCreateHost))
	mux.Handle("PATCH /api/hosts/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleUpdateHost))
	mux.Handle("PUT /api/hosts/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleUpdateHost))
	mux.Handle("DELETE /api/hosts/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleDeleteHost))
	mux.Handle("POST /api/hosts/{id}/toggle", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleToggleHost))
	mux.Handle("POST /api/hosts/reorder", withPerm(func(p models.AdminPermissions) bool { return p.CanManageHosts || p.CanManageInbounds }, s.handleReorderHosts))

	mux.Handle("GET /api/client-groups", withPerm(func(p models.AdminPermissions) bool {
		return p.CanCreateClient || p.CanEditClient || p.CanDeleteClient || p.CanViewStats
	}, s.handleListClientGroups))
	mux.Handle("POST /api/client-groups", withPerm(func(p models.AdminPermissions) bool { return p.CanCreateClient || p.CanEditClient }, s.handleCreateClientGroup))
	mux.Handle("PATCH /api/client-groups/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleUpdateClientGroup))
	mux.Handle("PUT /api/client-groups/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleUpdateClientGroup))
	mux.Handle("DELETE /api/client-groups/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanDeleteClient || p.CanEditClient }, s.handleDeleteClientGroup))

	mux.Handle("GET /api/clients", withPerm(func(p models.AdminPermissions) bool {
		return p.CanCreateClient || p.CanEditClient || p.CanDeleteClient || p.CanViewStats
	}, s.handleListClients))
	mux.Handle("GET /api/clients/{id}", withPerm(func(p models.AdminPermissions) bool {
		return p.CanCreateClient || p.CanEditClient || p.CanDeleteClient || p.CanViewStats
	}, s.handleGetClient))
	mux.Handle("POST /api/clients", withPerm(func(p models.AdminPermissions) bool { return p.CanCreateClient }, s.handleCreateClient))
	mux.Handle("POST /api/clients/bulk-create", withPerm(func(p models.AdminPermissions) bool { return p.CanCreateClient }, s.handleBulkCreateClients))
	mux.Handle("POST /api/clients/bulk", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient || p.CanDeleteClient }, s.handleBulkClientAction))
	mux.Handle("PATCH /api/clients/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleUpdateClient))
	mux.Handle("PUT /api/clients/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleUpdateClient))
	mux.Handle("POST /api/clients/{id}/reset-traffic", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleResetClientTraffic))
	mux.Handle("POST /api/clients/{id}/toggle", withPerm(func(p models.AdminPermissions) bool { return p.CanEditClient }, s.handleToggleClient))
	mux.Handle("DELETE /api/clients/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanDeleteClient }, s.handleDeleteClient))
	mux.Handle("GET /api/clients/{id}/export", withPerm(func(p models.AdminPermissions) bool {
		return p.CanCreateClient || p.CanEditClient || p.CanViewStats
	}, s.handleExportClient))

	mux.Handle("GET /api/outbounds", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds || p.CanManageRouting }, s.handleListOutbounds))
	mux.Handle("POST /api/outbounds", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleCreateOutbound))
	mux.Handle("POST /api/outbounds/tor-bulk", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleCreateTorOutboundsBulk))
	mux.Handle("PATCH /api/outbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleUpdateOutbound))
	mux.Handle("PUT /api/outbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleUpdateOutbound))
	mux.Handle("DELETE /api/outbounds/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleDeleteOutbound))
	mux.Handle("POST /api/outbounds/parse-uri", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleParseOutboundURI))
	mux.Handle("POST /api/outbounds/warp-register", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleRegisterWARP))
	mux.Handle("POST /api/outbounds/{id}/test", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleTestOutbound))
	mux.Handle("GET /api/vpn-providers", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleListVPNProviders))
	mux.Handle("POST /api/vpn-providers/accounts", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleCreateVPNProviderAccount))
	mux.Handle("DELETE /api/vpn-providers/accounts/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleDeleteVPNProviderAccount))
	mux.Handle("POST /api/vpn-providers/{provider}/catalog", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleVPNProviderCatalog))
	mux.Handle("POST /api/vpn-providers/{provider}/outbounds", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleCreateVPNProviderOutbounds))
	mux.Handle("POST /api/outbounds/import/preview", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handlePreviewOutboundImport))
	mux.Handle("POST /api/outbounds/import", withPerm(func(p models.AdminPermissions) bool { return p.CanManageOutbounds }, s.handleImportOutbounds))

	mux.Handle("GET /api/routing", withPerm(func(p models.AdminPermissions) bool { return p.CanManageRouting }, s.handleListRoutingRules))
	mux.Handle("POST /api/routing", withPerm(func(p models.AdminPermissions) bool { return p.CanManageRouting }, s.handleCreateRoutingRule))
	mux.Handle("PATCH /api/routing/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageRouting }, s.handleUpdateRoutingRule))
	mux.Handle("PUT /api/routing/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageRouting }, s.handleUpdateRoutingRule))
	mux.Handle("DELETE /api/routing/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageRouting }, s.handleDeleteRoutingRule))

	mux.Handle("GET /api/tunnels", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes || p.CanViewStats }, s.handleListTunnels))
	mux.Handle("POST /api/tunnels", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleCreateTunnel))
	mux.Handle("PATCH /api/tunnels/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleUpdateTunnel))
	mux.Handle("PUT /api/tunnels/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleUpdateTunnel))
	mux.Handle("POST /api/tunnels/{id}/toggle", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleToggleTunnel))
	mux.Handle("POST /api/tunnels/{id}/test", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes || p.CanViewStats }, s.handleTestTunnel))
	mux.Handle("DELETE /api/tunnels/{id}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageNodes }, s.handleDeleteTunnel))

	mux.Handle("POST /api/autoconfig/analyze", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleAutoConfigAnalyze))
	mux.Handle("POST /api/autoconfig/apply", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleAutoConfigApply))

	mux.Handle("GET /api/node-panels", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageNodes || p.CanViewStats || p.CanManageInbounds || p.CanCreateClient || p.CanEditClient || len(p.AllowedNodes) > 0
	}, s.handleListNodePanels))
	mux.Handle("POST /api/node-panels", superOnly(s.handleCreateNodePanel))
	mux.Handle("PATCH /api/node-panels/{id}", superOnly(s.handleUpdateNodePanel))
	mux.Handle("PUT /api/node-panels/{id}", superOnly(s.handleUpdateNodePanel))
	mux.Handle("DELETE /api/node-panels/{id}", superOnly(s.handleDeleteNodePanel))
	mux.Handle("POST /api/node-panels/test", superOnly(s.handleTestNodePanelDraft))
	mux.Handle("POST /api/node-panels/{id}/test", superOnly(s.handleTestNodePanelByID))
	mux.Handle("GET /api/node-panels/{id}/nodes", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageNodes || p.CanViewStats || p.CanManageInbounds || p.CanCreateClient || p.CanEditClient || len(p.AllowedNodes) > 0
	}, s.handleNodePanelListNodes))
	mux.Handle("GET /api/node-panels/{id}/inbounds", withPerm(func(p models.AdminPermissions) bool {
		return p.CanManageInbounds || p.CanViewStats || p.CanCreateClient || p.CanEditClient || len(p.AllowedNodes) > 0
	}, s.handleNodePanelListInbounds))
	mux.Handle("POST /api/node-panels/{id}/inbounds", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleNodePanelCreateInbound))
	mux.Handle("PATCH /api/node-panels/{id}/inbounds/{inboundId}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleNodePanelUpdateInbound))
	mux.Handle("PUT /api/node-panels/{id}/inbounds/{inboundId}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleNodePanelUpdateInbound))
	mux.Handle("POST /api/node-panels/{id}/inbounds/{inboundId}/toggle", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleNodePanelToggleInbound))
	mux.Handle("DELETE /api/node-panels/{id}/inbounds/{inboundId}", withPerm(func(p models.AdminPermissions) bool { return p.CanManageInbounds }, s.handleNodePanelDeleteInbound))
	mux.Handle("GET /api/node-panels/{id}/clients", superOnly(s.handleNodePanelListClients))
	mux.Handle("POST /api/node-panels/{id}/clients", superOnly(s.handleNodePanelCreateClient))
	mux.Handle("POST /api/node-panels/{id}/clients/{clientKey}/toggle", superOnly(s.handleNodePanelToggleClient))
	mux.Handle("POST /api/node-panels/{id}/clients/{clientKey}/reset-traffic", superOnly(s.handleNodePanelResetClientTraffic))
	mux.Handle("DELETE /api/node-panels/{id}/clients/{clientKey}", superOnly(s.handleNodePanelDeleteClient))
	mux.Handle("GET /api/node-panels/{id}/clients/{clientKey}/export", superOnly(s.handleNodePanelExportClient))

	mux.Handle("GET /api/federation-keys", superOnly(s.handleListFederationKeys))
	mux.Handle("POST /api/federation-keys", superOnly(s.handleCreateFederationKey))
	mux.Handle("PATCH /api/federation-keys/{id}", superOnly(s.handleUpdateFederationKey))
	mux.Handle("DELETE /api/federation-keys/{id}", superOnly(s.handleDeleteFederationKey))

	mux.Handle("GET /api/federation/status", s.requireFederationKey(models.PermReadOnly, s.handleFedStatus))
	mux.Handle("GET /api/federation/inbounds", s.requireFederationKey(models.PermReadOnly, s.handleFedListInbounds))
	mux.Handle("GET /api/federation/clients", s.requireFederationKey(models.PermReadOnly, s.handleFedListClients))
	mux.Handle("GET /api/federation/clients/{id}/export", s.requireFederationKey(models.PermReadOnly, s.handleFedExportClient))

	mux.Handle("POST /api/federation/clients", s.requireFederationKey(models.PermClientManagement, s.handleFedCreateClient))
	mux.Handle("PATCH /api/federation/clients/{id}", s.requireFederationKey(models.PermClientManagement, s.handleFedUpdateClient))
	mux.Handle("POST /api/federation/clients/{id}/toggle", s.requireFederationKey(models.PermClientManagement, s.handleFedToggleClient))
	mux.Handle("POST /api/federation/clients/{id}/reset-traffic", s.requireFederationKey(models.PermClientManagement, s.handleFedResetClientTraffic))
	mux.Handle("DELETE /api/federation/clients/{id}", s.requireFederationKey(models.PermClientManagement, s.handleFedDeleteClient))

	mux.Handle("POST /api/federation/inbounds", s.requireFederationKey(models.PermFullControl, s.handleFedCreateInbound))
	mux.Handle("PATCH /api/federation/inbounds/{id}", s.requireFederationKey(models.PermFullControl, s.handleFedUpdateInbound))
	mux.Handle("POST /api/federation/inbounds/{id}/toggle", s.requireFederationKey(models.PermFullControl, s.handleFedToggleInbound))
	mux.Handle("DELETE /api/federation/inbounds/{id}", s.requireFederationKey(models.PermFullControl, s.handleFedDeleteInbound))
	mux.Handle("GET /api/federation/hosts", s.requireFederationKey(models.PermFullControl, s.handleFedListHosts))
	mux.Handle("POST /api/federation/hosts", s.requireFederationKey(models.PermFullControl, s.handleFedCreateHost))
	mux.Handle("PATCH /api/federation/hosts/{id}", s.requireFederationKey(models.PermFullControl, s.handleFedUpdateHost))
	mux.Handle("DELETE /api/federation/hosts/{id}", s.requireFederationKey(models.PermFullControl, s.handleFedDeleteHost))

	mux.HandleFunc("/", s.handleSPA)

	corsOrigins := []string{}
	if s.cfg != nil && s.cfg.CORSOrigins != "" {
		corsOrigins = middleware.ParseCORSAllowlist(s.cfg.CORSOrigins)
	}
	return middleware.RequestID(
		middleware.Recover(
			middleware.AccessLog(
				middleware.SecurityHeaders(
					middleware.CORS(corsOrigins, s.store,
						middleware.StrictDomainLock(s.store,
							middleware.DynamicPathRouter(s.store, maxBodyLimitMiddleware(mux)),
						),
					),
				),
			),
		),
	)
}

func (s *Server) EnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("POST /api/enroll", s.enrollRateLimit(s.handleEnrollAgent))
	mux.HandleFunc("GET /api/bootstrap/node/{token}", s.enrollRateLimit(s.handleBootstrapNode))
	mux.HandleFunc("GET /api/bootstrap/mixel/{token}", s.enrollRateLimit(s.handleBootstrapMixel))
	return maxBodyLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, markControlPlaneRequest(r))
	}))
}

type enrollStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *enrollStatusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *enrollStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (s *Server) enrollRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.enrollLimiter == nil {
			next(w, r)
			return
		}
		key := "enroll:" + auth.ClientIP(r)
		if blocked, retryAfter := s.enrollLimiter.IsBlocked(key); blocked {
			seconds := int(retryAfter.Seconds())
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeError(w, http.StatusTooManyRequests, "too many enrollment attempts")
			return
		}
		rec := &enrollStatusWriter{ResponseWriter: w, status: http.StatusOK}
		next(rec, r)
		if rec.status >= 400 {
			s.enrollLimiter.RecordFailure(key)
		}
	}
}

func maxBodyLimitMiddleware(next http.Handler) http.Handler {
	const defaultMaxBodyBytes = 2 << 20
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/settings/sub-template", "/api/settings/backup/restore", "/api/migration/preview":
			next.ServeHTTP(w, r)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "mixgate-master",
	})
}

// handleHealthReady reports readiness: the database must answer a query.
func (s *Server) handleHealthReady(w http.ResponseWriter, r *http.Request) {
	_ = s.store.GetSettingOrDefault(r.Context(), "__health_probe__", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ready",
		"service":  "mixgate-master",
		"database": "ok",
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		writeError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if s.webFS == nil {
		writeError(w, http.StatusNotFound, "frontend bundle not available")
		return
	}

	cleaned := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if cleaned != "" && cleaned != "." {
		if fileData, err := fs.ReadFile(s.webFS, cleaned); err == nil {
			serveAsset(w, r, cleaned, fileData)
			return
		}
	}

	indexBytes, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		writeError(w, http.StatusNotFound, "index not found")
		return
	}

	basePath := middleware.BasePathFromContext(r.Context())
	rendered := bytes.ReplaceAll(indexBytes, []byte("/__MIXGATE_BASE__/"), []byte(basePath+"/"))
	rendered = bytes.ReplaceAll(rendered, []byte("__MIXGATE_BASE__"), []byte(basePath))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rendered)
}

func serveAsset(w http.ResponseWriter, r *http.Request, name string, data []byte) {
	switch {
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	case strings.HasSuffix(name, ".png"):
		w.Header().Set("Content-Type", "image/png")
	case strings.HasSuffix(name, ".ico"):
		w.Header().Set("Content-Type", "image/x-icon")
	case strings.HasSuffix(name, ".json"):
		w.Header().Set("Content-Type", "application/json")
	case strings.HasSuffix(name, ".woff2"):
		w.Header().Set("Content-Type", "font/woff2")
	}
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	if status >= 500 {
		requestID := w.Header().Get(middleware.RequestIDHeader)
		log.Printf("http error request_id=%s status=%d error=%s", requestID, status, msg)
		clean := msg
		if idx := strings.Index(clean, ": "); idx > 0 {
			clean = clean[:idx]
		}
		if len(clean) > 160 || strings.Contains(clean, "/") || strings.Contains(clean, "\\") {
			clean = "internal server error"
		}
		payload := map[string]any{"error": clean}
		if requestID != "" {
			payload["request_id"] = requestID
		}
		writeJSON(w, status, payload)
		return
	}
	writeJSON(w, status, map[string]any{"error": msg})
}

func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func writeDecodeError(w http.ResponseWriter, err error, fallbackMsg string) {
	if isMaxBytesError(err) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds maximum allowed size")
		return
	}
	writeError(w, http.StatusBadRequest, fallbackMsg)
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
