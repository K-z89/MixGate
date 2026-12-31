package publicapi

import (
	"net/http"

	"mixgate/internal/config"
	"mixgate/internal/events"
)

func (h *Handler) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeJSON(w, http.StatusOK, BuildOpenAPISpec())
}

func BuildOpenAPISpec() map[string]any {
	errorRef := map[string]any{"$ref": "#/components/schemas/ErrorResponse"}
	errResp := func(desc string) map[string]any {
		return map[string]any{
			"description": desc,
			"content": map[string]any{
				"application/json": map[string]any{"schema": errorRef},
			},
		}
	}
	okJSON := func(desc string, schema map[string]any) map[string]any {
		return map[string]any{
			"description": desc,
			"content": map[string]any{
				"application/json": map[string]any{"schema": schema},
			},
		}
	}
	objSchema := func(props map[string]any, req ...string) map[string]any {
		s := map[string]any{"type": "object", "properties": props}
		if len(req) > 0 {
			s["required"] = req
		}
		return s
	}
	stdErrors := func() map[string]any {
		return map[string]any{
			"401": errResp("Missing or invalid credentials / API key"),
			"403": errResp("Insufficient permissions, CSRF failure, disabled key, or quota exceeded"),
			"429": errResp("Rate limit exceeded"),
			"503": errResp("Panel or hub temporarily unavailable"),
		}
	}
	withStd := func(m map[string]any) map[string]any {
		for k, v := range stdErrors() {
			if _, exists := m[k]; !exists {
				m[k] = v
			}
		}
		return m
	}
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{
			"required": true,
			"content": map[string]any{
				"application/json": map[string]any{"schema": schema},
			},
		}
	}
	idParam := map[string]any{
		"name":        "id",
		"in":          "path",
		"required":    true,
		"description": "Numeric resource identifier",
		"schema":      map[string]any{"type": "integer", "format": "int64", "minimum": 1},
	}
	strIDParam := map[string]any{
		"name":        "id",
		"in":          "path",
		"required":    true,
		"description": "UUID resource identifier",
		"schema":      map[string]any{"type": "string"},
	}

	webhooksMap := map[string]any{}
	for _, ev := range events.AllTypes {
		webhooksMap[ev] = map[string]any{
			"post": map[string]any{
				"summary":     "Webhook notification for " + ev,
				"operationId": "webhook_" + ev,
				"tags":        []string{"Webhooks"},
				"parameters": []map[string]any{
					{
						"name":        "X-MixGate-Event",
						"in":          "header",
						"required":    true,
						"description": "Event identifier",
						"schema":      map[string]any{"type": "string", "const": ev},
					},
					{
						"name":        "X-MixGate-Event-ID",
						"in":          "header",
						"required":    true,
						"description": "Unique UUIDv4 event delivery identifier; store seen IDs in a TTL replay cache (>= 300s) and reject duplicates",
						"schema":      map[string]any{"type": "string", "format": "uuid"},
					},
					{
						"name":        "X-MixGate-Timestamp",
						"in":          "header",
						"required":    true,
						"description": "Unix timestamp in seconds when the webhook was signed; reject deliveries where abs(now - timestamp) > 300",
						"schema":      map[string]any{"type": "string", "example": "1735689600"},
					},
					{
						"name":        "X-MixGate-Signature-256",
						"in":          "header",
						"required":    true,
						"description": "Canonical V2 HMAC-SHA256 signature over the length-prefixed encoding '<len>:<timestamp><len>:<event_id><len>:<raw_body>' formatted as sha256=<hex>; decode hex, require 32 bytes, compare raw MAC bytes in constant time",
						"schema":      map[string]any{"type": "string", "example": "sha256=8f4b2e..."},
					},
				},
				"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/WebhookPayload"}),
				"responses": map[string]any{
					"200": map[string]any{"description": "Webhook received successfully"},
				},
			},
		}
	}

	spec := map[string]any{
		"openapi":           "3.1.0",
		"jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
		"info": map[string]any{
			"title":       "MixGate Control Plane & Public Bot REST API",
			"version":     config.Version,
			"summary":     "Complete OpenAPI 3.1 specification covering Panel Administration APIs, Multi-Engine Tunnels, Public Bot API v1, and HMAC-SHA256 signed Webhooks.",
			"description": "Panel endpoints use session cookies + `X-CSRF-Token` under the admin's secret custom path. Public Bot API v1 (`/api/v1/*`) authenticates via `X-API-Key: mgapi_...` or `Authorization: Bearer mgapi_...`. Reseller keys inherit node/inbound scope and quota limits.",
		},
		"servers": []map[string]any{
			{"url": "/", "description": "Current MixGate Master Panel"},
		},
		"security": []map[string]any{
			{"ApiKeyHeader": []string{}},
			{"BearerAuth": []string{}},
			{"SessionCookie": []string{}},
		},
		"tags": []map[string]any{
			{"name": "Auth & 2FA", "description": "Panel authentication, session lifecycle, password management, and TOTP 2FA"},
			{"name": "Dashboard & System", "description": "Cluster telemetry, GitHub release versions, panel version switching, and restarts"},
			{"name": "Nodes & Relays", "description": "node_mix VPN nodes, mixel Iran relays, Xray versions, and tunnel engine installs"},
			{"name": "Tunnels", "description": "Multi-engine Iran <-> Foreign tunnels (Native, Backhaul, Rathole, GOST v3)"},
			{"name": "Inbounds & Auto-Config", "description": "Kernel WireGuard, AmneziaWG, Xray Reality, MTProto, Reality probe, and Auto-Config"},
			{"name": "Hosts", "description": "Managed CDN/SNI/Tunnel subscription host entries per inbound"},
			{"name": "Clients & Groups", "description": "Multi-inbound clients, client groups, smart search, bulk actions, and exports"},
			{"name": "Outbounds & Routing", "description": "WARP, WireGuard, VLESS/VMess outbounds and per-inbound routing/PBR rules"},
			{"name": "Migration", "description": "Preview and import external panel database exports into MixGate"},
			{"name": "Backups & Telegram", "description": "Encrypted backup export/restore and scheduled nightly Telegram backups"},
			{"name": "Public Bot API v1", "description": "Scoped REST API for sales bots, billing integrations, and automation"},
			{"name": "Webhooks", "description": "HMAC-SHA256 signed outgoing event notifications"},
		},
		"paths": map[string]any{
			"/api/auth/login": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Sign in with username, password, and optional TOTP code",
					"operationId": "authLogin",
					"requestBody": jsonBody(objSchema(map[string]any{
						"username":  map[string]any{"type": "string"},
						"password":  map[string]any{"type": "string"},
						"totp_code": map[string]any{"type": "string"},
					}, "username", "password")),
					"responses": withStd(map[string]any{
						"200": okJSON("Authenticated admin session", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}})),
					}),
				},
			},
			"/api/auth/logout": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "End current admin session",
					"operationId": "authLogout",
					"responses":   withStd(map[string]any{"200": okJSON("Logged out", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/auth/me": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Get currently authenticated admin profile",
					"operationId": "authMe",
					"responses":   withStd(map[string]any{"200": okJSON("Current admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}))}),
				},
			},
			"/api/auth/totp/setup": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Generate a new TOTP 2FA secret and otpauth URI",
					"operationId": "authTOTPSetup",
					"responses": withStd(map[string]any{
						"200": okJSON("TOTP setup secret", objSchema(map[string]any{
							"secret":      map[string]any{"type": "string"},
							"otpauth_uri": map[string]any{"type": "string"},
						})),
					}),
				},
			},
			"/api/auth/totp/enable": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Verify a 6-digit TOTP code and enable 2FA",
					"operationId": "authTOTPEnable",
					"requestBody": jsonBody(objSchema(map[string]any{"code": map[string]any{"type": "string"}}, "code")),
					"responses":   withStd(map[string]any{"200": okJSON("2FA enabled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/auth/totp/disable": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Auth & 2FA"},
					"summary":     "Disable TOTP 2FA for the current admin",
					"operationId": "authTOTPDisable",
					"responses":   withStd(map[string]any{"200": okJSON("2FA disabled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/dashboard/info": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Get cluster health, hardware telemetry, nodes, tunnels, and time-range history",
					"operationId": "dashboardInfo",
					"parameters": []map[string]any{
						{
							"name":        "window",
							"in":          "query",
							"required":    false,
							"description": "Telemetry chart window (2m, 10m, 30m, 1h, 24h)",
							"schema":      map[string]any{"type": "string", "enum": []string{"2m", "10m", "30m", "1h", "24h"}, "default": "10m"},
						},
					},
					"responses": withStd(map[string]any{"200": okJSON("Dashboard snapshot", map[string]any{"$ref": "#/components/schemas/DashboardInfo"})}),
				},
			},
			"/api/settings": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Get panel domains, subscription branding, stealth alias, and anti-ban policy settings",
					"operationId": "getSettings",
					"responses":   withStd(map[string]any{"200": okJSON("Panel settings", objSchema(map[string]any{"settings": map[string]any{"type": "object"}}))}),
				},
				"put": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Update panel settings and push policy updates to connected nodes",
					"operationId": "updateSettings",
					"requestBody": jsonBody(objSchema(map[string]any{"panel_domain": map[string]any{"type": "string"}, "sub_domain": map[string]any{"type": "string"}, "panel_port": map[string]any{"type": "integer"}, "sub_port": map[string]any{"type": "integer"}, "global_dns": map[string]any{"type": "string"}, "panel_enabled": map[string]any{"type": "boolean"}})),
					"responses":   withStd(map[string]any{"200": okJSON("Updated settings", objSchema(map[string]any{"settings": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/settings/panel-path": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Update the secret custom panel URL path for the super admin",
					"operationId": "updatePanelPath",
					"requestBody": jsonBody(objSchema(map[string]any{"panel_path": map[string]any{"type": "string", "example": "/mg-admin"}}, "panel_path")),
					"responses":   withStd(map[string]any{"200": okJSON("Updated panel path", objSchema(map[string]any{"panel_path": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/system/releases": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "List MixGate and Xray-core releases with upgrade/downgrade classification",
					"operationId": "getSystemReleases",
					"responses":   withStd(map[string]any{"200": okJSON("Release list", objSchema(map[string]any{"current_panel_version": map[string]any{"type": "string"}, "panel_releases": map[string]any{"type": "array"}, "xray_releases": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/system/panel-version": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Start an asynchronous panel update job to a specific release tag; poll the status endpoint for progress, errors and remediation",
					"operationId": "setPanelVersion",
					"requestBody": jsonBody(objSchema(map[string]any{"version": map[string]any{"type": "string", "example": "v0.4.0"}}, "version")),
					"responses":   withStd(map[string]any{"202": okJSON("Update job accepted", objSchema(map[string]any{"state": map[string]any{"type": "string"}, "target_version": map[string]any{"type": "string"}})), "409": okJSON("Update already running", objSchema(map[string]any{"state": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/system/panel-version/status": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Panel update job progress, preflight, error code and exact root remediation command",
					"operationId": "getPanelUpdateStatus",
					"responses":   withStd(map[string]any{"200": okJSON("Update status", objSchema(map[string]any{"state": map[string]any{"type": "string"}, "target_version": map[string]any{"type": "string"}, "error": map[string]any{"type": "string"}, "remediation": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/settings/database/reset": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Reset database to fresh-install state after mandatory encrypted pre-reset backup; SuperAdmin with step-up re-auth and typed confirmation",
					"operationId": "resetDatabase",
					"requestBody": jsonBody(objSchema(map[string]any{"confirmation": map[string]any{"type": "string", "example": "RESET DATABASE"}}, "confirmation")),
					"responses":   withStd(map[string]any{"200": okJSON("Database reset; one-time initial credentials returned", objSchema(map[string]any{"backup_filename": map[string]any{"type": "string"}, "panel_path": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/settings/restart-panel": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Dashboard & System"},
					"summary":     "Gracefully restart the mixgate-master service",
					"operationId": "restartPanel",
					"responses":   withStd(map[string]any{"200": okJSON("Restart scheduled", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "List all node_mix VPN nodes and mixel Iran relays with telemetry & engine versions",
					"operationId": "panelListNodes",
					"responses":   withStd(map[string]any{"200": okJSON("Nodes list", objSchema(map[string]any{"nodes": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/NodeServer"}}, "master_version": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/enroll-token": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Generate a one-time 10-minute mTLS enrollment token and bootstrap command",
					"operationId": "createEnrollToken",
					"requestBody": jsonBody(objSchema(map[string]any{
						"node_name":   map[string]any{"type": "string"},
						"target_type": map[string]any{"type": "string", "enum": []string{"node_mix", "mixel"}},
					}, "node_name")),
					"responses": withStd(map[string]any{"201": okJSON("Enrollment command", objSchema(map[string]any{"token": map[string]any{"type": "string"}, "command": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/{id}/update": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Trigger verified self-update on a connected node_mix or mixel agent",
					"operationId": "updateNodeAgent",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Update dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/update-all": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Update all outdated connected agents to match Master version",
					"operationId": "updateAllNodes",
					"responses":   withStd(map[string]any{"200": okJSON("Batch update status", objSchema(map[string]any{"triggered": map[string]any{"type": "array"}, "skipped": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/nodes/{id}": map[string]any{
				"delete": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Delete a node or relay and disconnect its agent",
					"operationId": "deleteNode",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/xray-version-all": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Install or switch Xray-core version on all connected node_mix servers",
					"operationId": "setAllNodesXrayVersion",
					"requestBody": jsonBody(objSchema(map[string]any{"version": map[string]any{"type": "string", "example": "latest"}}, "version")),
					"responses":   withStd(map[string]any{"200": okJSON("Batch xray version switch status", objSchema(map[string]any{"triggered": map[string]any{"type": "array"}, "skipped": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/nodes/{id}/xray-version": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Install or switch Xray-core version on a node_mix server",
					"operationId": "setNodeXrayVersion",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"version": map[string]any{"type": "string", "example": "latest"}}, "version")),
					"responses":   withStd(map[string]any{"200": okJSON("Xray version switch dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/{id}/xray-config": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Fetch active rendered Xray JSON configuration for a node with private keys and passwords redacted",
					"operationId": "getNodeXrayConfig",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Sanitized Xray JSON config", objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "node_name": map[string]any{"type": "string"}, "xray_running": map[string]any{"type": "boolean"}, "xray_version": map[string]any{"type": "string"}, "redacted": map[string]any{"type": "boolean"}, "config_json": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/nodes/{id}/xray-metrics": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Fetch live Xray per-inbound, per-outbound traffic counters and core runtime stats from a node",
					"operationId": "getNodeXrayMetrics",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Xray engine metrics", map[string]any{"$ref": "#/components/schemas/XrayMetricsSnapshot"})}),
				},
			},
			"/api/nodes/{id}/engines/install": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Download and install official Backhaul, Rathole, or GOST v3 binary in pure Go on a node or relay",
					"operationId": "installNodeTunnelEngine",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{
						"engine":  map[string]any{"type": "string", "enum": []string{"backhaul", "rathole", "gost", "udp2raw"}},
						"version": map[string]any{"type": "string", "example": "latest"},
					}, "engine")),
					"responses": withStd(map[string]any{
						"200": okJSON("Installed engine details", objSchema(map[string]any{
							"engine":    map[string]any{"type": "string"},
							"installed": map[string]any{"type": "boolean"},
							"version":   map[string]any{"type": "string"},
							"path":      map[string]any{"type": "string"},
						})),
					}),
				},
			},
			"/api/nodes/{id}/restart-engine": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Nodes & Relays"},
					"summary":     "Restart Xray or tunnel engine on a connected node",
					"operationId": "restartNodeEngine",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"engine": map[string]any{"type": "string", "enum": []string{"all", "xray", "tunnels", "agent"}}})),
					"responses":   withStd(map[string]any{"200": okJSON("Restart dispatched", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/tunnels": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "List all Iran <-> Foreign tunnels across Native, Backhaul, Rathole, and GOST v3",
					"operationId": "panelListTunnels",
					"responses":   withStd(map[string]any{"200": okJSON("Tunnels list", objSchema(map[string]any{"tunnels": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Create a multi-engine tunnel and immediately sync both Iran mixel and Kharej node_mix",
					"operationId": "createTunnel",
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateTunnelRequest"}),
					"responses":   withStd(map[string]any{"201": okJSON("Created tunnel", objSchema(map[string]any{"tunnel": map[string]any{"$ref": "#/components/schemas/Tunnel"}}))}),
				},
			},
			"/api/tunnels/{id}": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Update tunnel engine, transport, ports, or limits and push immediate dual-side sync",
					"operationId": "patchTunnel",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateTunnelRequest"}),
					"responses":   withStd(map[string]any{"200": okJSON("Updated tunnel", objSchema(map[string]any{"tunnel": map[string]any{"$ref": "#/components/schemas/Tunnel"}}))}),
				},
				"put": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Update tunnel engine, transport, ports, or limits and push immediate dual-side sync",
					"operationId": "updateTunnel",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateTunnelRequest"}),
					"responses":   withStd(map[string]any{"200": okJSON("Updated tunnel", objSchema(map[string]any{"tunnel": map[string]any{"$ref": "#/components/schemas/Tunnel"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Delete tunnel and clean up both endpoints",
					"operationId": "deleteTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/tunnels/{id}/toggle": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Enable or disable a tunnel with immediate dual-side sync",
					"operationId": "toggleTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Toggle result", objSchema(map[string]any{"enabled": map[string]any{"type": "boolean"}}))}),
				},
			},
			"/api/tunnels/{id}/test": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Tunnels"},
					"summary":     "Run live end-to-end carrier RTT, Kharej target port, and firewall port check",
					"operationId": "testTunnel",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Live diagnostic report", map[string]any{"$ref": "#/components/schemas/TunnelTestResponse"})}),
				},
			},
			"/api/inbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "List all VPN and proxy inbounds",
					"operationId": "panelListInbounds",
					"responses":   withStd(map[string]any{"200": okJSON("Inbounds list", objSchema(map[string]any{"inbounds": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Create an inbound and sync target node_mix",
					"operationId": "createInbound",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "tag": map[string]any{"type": "string"}, "protocol": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "settings": map[string]any{"type": "object"}, "traffic_coefficient": map[string]any{"type": "number", "default": 1, "exclusiveMinimum": 0, "maximum": 10}}, "node_id", "tag", "protocol", "listen_port")),
					"responses":   withStd(map[string]any{"201": okJSON("Created inbound", objSchema(map[string]any{"inbound": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}))}),
				},
			},
			"/api/inbounds/{id}": map[string]any{
				"put": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Update inbound and atomically cascade changes to clients, hosts, tunnels, node_mix, and mixel",
					"operationId": "updateInbound",
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{"tag": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "sub_order": map[string]any{"type": "integer"}, "settings": map[string]any{"type": "object"}, "enabled": map[string]any{"type": "boolean"}, "traffic_coefficient": map[string]any{"type": "number", "exclusiveMinimum": 0, "maximum": 10}})),
					"responses":   withStd(map[string]any{"200": okJSON("Updated inbound", objSchema(map[string]any{"inbound": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Delete inbound and sync target node",
					"operationId": "deleteInbound",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/inbounds/{id}/clone": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Clone an existing inbound onto an available listen port on the same node",
					"operationId": "cloneInbound",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"201": okJSON("Cloned inbound", objSchema(map[string]any{"inbound": map[string]any{"$ref": "#/components/schemas/InboundSummary"}}))}),
				},
			},
			"/api/inbounds/bulk": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Bulk enable, disable, or reset traffic across filtered inbounds",
					"operationId": "bulkInboundAction",
					"requestBody": jsonBody(objSchema(map[string]any{"action": map[string]any{"type": "string", "enum": []string{"enable", "disable", "reset_traffic"}}, "inbound_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}, "action")),
					"responses":   withStd(map[string]any{"200": okJSON("Bulk action report", objSchema(map[string]any{"action": map[string]any{"type": "string"}, "affected": map[string]any{"type": "integer"}}))}),
				},
			},
			"/api/inbounds/export-links": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Export all active client share URIs across filtered inbounds ordered by sub_order",
					"operationId": "exportInboundLinks",
					"parameters": []map[string]any{
						{"name": "node_id", "in": "query", "schema": map[string]any{"type": "integer"}},
						{"name": "inbound_ids", "in": "query", "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{"200": okJSON("Exported share URIs", objSchema(map[string]any{"links": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "count": map[string]any{"type": "integer"}}))}),
				},
			},
			"/api/inbounds/probe-reality": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Probe TLS 1.3 + HTTP/2 Reality camouflage SNI candidates from a node",
					"operationId": "probeReality",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}})),
					"responses":   withStd(map[string]any{"200": okJSON("Probe results", objSchema(map[string]any{"results": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/autoconfig/analyze": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Analyze node network, DNS, MTU, Reality SNI, and recommend optimal TCP-Mux tunnel",
					"operationId": "autoConfigAnalyze",
					"requestBody": jsonBody(objSchema(map[string]any{"foreign_node_id": map[string]any{"type": "integer"}, "iran_node_id": map[string]any{"type": "integer"}, "desired_profile": map[string]any{"type": "string", "enum": []string{"kernel_wireguard", "amneziawg", "vless_reality", "hybrid_wg_reality"}}}, "foreign_node_id", "desired_profile")),
					"responses":   withStd(map[string]any{"200": okJSON("Auto-Config plan", objSchema(map[string]any{"plan": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/autoconfig/apply": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Inbounds & Auto-Config"},
					"summary":     "Apply Auto-Config plan to create inbounds, tunnel, and managed hosts atomically",
					"operationId": "autoConfigApply",
					"requestBody": jsonBody(objSchema(map[string]any{"foreign_node_id": map[string]any{"type": "integer"}, "desired_profile": map[string]any{"type": "string"}}, "foreign_node_id", "desired_profile")),
					"responses":   withStd(map[string]any{"201": okJSON("Applied resources", objSchema(map[string]any{"inbounds": map[string]any{"type": "array"}, "tunnel": map[string]any{"type": "object"}, "hosts": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/hosts": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "List managed subscription hosts across all inbounds",
					"operationId": "listHosts",
					"responses":   withStd(map[string]any{"200": okJSON("Hosts list", objSchema(map[string]any{"hosts": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Create a managed host override for an inbound",
					"operationId": "createHost",
					"requestBody": jsonBody(objSchema(map[string]any{"inbound_id": map[string]any{"type": "integer"}, "address": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "remark": map[string]any{"type": "string"}}, "inbound_id", "address")),
					"responses":   withStd(map[string]any{"201": okJSON("Created host", objSchema(map[string]any{"host": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/hosts/{id}": map[string]any{
				"put": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Update a managed host entry",
					"operationId": "updateHost",
					"parameters":  []map[string]any{strIDParam},
					"requestBody": jsonBody(objSchema(map[string]any{"address": map[string]any{"type": "string"}, "port": map[string]any{"type": "integer"}, "sni": map[string]any{"type": "string"}})),
					"responses":   withStd(map[string]any{"200": okJSON("Updated host", objSchema(map[string]any{"host": map[string]any{"type": "object"}}))}),
				},
				"delete": map[string]any{
					"tags":        []string{"Hosts"},
					"summary":     "Delete a managed host entry",
					"operationId": "deleteHost",
					"parameters":  []map[string]any{strIDParam},
					"responses":   withStd(map[string]any{"200": okJSON("Deleted", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/clients": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "List clients with smart search (name, UUID, note, or pasted subscription URL)",
					"operationId": "panelListClients",
					"parameters": []map[string]any{
						{"name": "q", "in": "query", "schema": map[string]any{"type": "string"}},
						{"name": "group_id", "in": "query", "schema": map[string]any{"type": "integer"}},
						{"name": "inbound_id", "in": "query", "schema": map[string]any{"type": "integer"}},
						{"name": "status", "in": "query", "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{"200": okJSON("Clients list", objSchema(map[string]any{"clients": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Client"}}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Create a multi-inbound VPN client",
					"operationId": "panelCreateClient",
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateClientRequest"}),
					"responses":   withStd(map[string]any{"201": okJSON("Created client", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}))}),
				},
			},
			"/api/clients/bulk": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Bulk enable, disable, reset traffic, assign group, add/remove inbounds, or delete clients",
					"operationId": "bulkClientsAction",
					"requestBody": jsonBody(objSchema(map[string]any{
						"action":     map[string]any{"type": "string", "enum": []string{"enable", "disable", "reset_traffic", "delete", "set_group", "attach_inbounds", "detach_inbounds"}},
						"client_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					}, "action", "client_ids")),
					"responses": withStd(map[string]any{"200": okJSON("Bulk action report", objSchema(map[string]any{"affected": map[string]any{"type": "integer"}}))}),
				},
			},
			"/api/clients/{id}/export": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Export dynamically derived live configs, WireGuard profiles, share URIs, and subscription URLs",
					"operationId": "panelExportClient",
					"parameters":  []map[string]any{idParam},
					"responses":   withStd(map[string]any{"200": okJSON("Exported client bundle", map[string]any{"$ref": "#/components/schemas/ClientExportResponse"})}),
				},
			},
			"/api/client-groups": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "List client groups with default inbound templates",
					"operationId": "listClientGroups",
					"responses":   withStd(map[string]any{"200": okJSON("Client groups", objSchema(map[string]any{"groups": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Clients & Groups"},
					"summary":     "Create a client group",
					"operationId": "createClientGroup",
					"requestBody": jsonBody(objSchema(map[string]any{"name": map[string]any{"type": "string"}, "color": map[string]any{"type": "string"}, "default_inbound_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}, "name")),
					"responses":   withStd(map[string]any{"201": okJSON("Created group", objSchema(map[string]any{"group": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/outbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "List configured WARP, WireGuard, VLESS, and VMess outbounds",
					"operationId": "listOutbounds",
					"responses":   withStd(map[string]any{"200": okJSON("Outbounds list", objSchema(map[string]any{"outbounds": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "Create an outbound and sync target node",
					"operationId": "createOutbound",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "tag": map[string]any{"type": "string"}, "protocol": map[string]any{"type": "string", "enum": []string{"wireguard", "warp", "vless", "vmess"}}, "settings": map[string]any{"type": "object"}}, "node_id", "tag", "protocol")),
					"responses":   withStd(map[string]any{"201": okJSON("Created outbound", objSchema(map[string]any{"outbound": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/outbounds/tor-bulk": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "Create Tor outbounds for many exit countries in one batch, with per-item created/skipped/error results",
					"operationId": "createTorOutboundsBulk",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "tag_prefix": map[string]any{"type": "string"}, "exit_countries": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 249}, "all": map[string]any{"type": "boolean"}, "enabled": map[string]any{"type": "boolean"}}, "node_id")),
					"responses":   withStd(map[string]any{"201": okJSON("Bulk Tor result with per-item results", objSchema(map[string]any{"created": map[string]any{"type": "array"}, "results": map[string]any{"type": "array"}, "skipped": map[string]any{"type": "array"}, "errors": map[string]any{"type": "array"}, "created_count": map[string]any{"type": "integer"}, "skipped_count": map[string]any{"type": "integer"}, "error_count": map[string]any{"type": "integer"}})), "200": okJSON("Nothing created; all items skipped or failed, see per-item results", objSchema(map[string]any{"results": map[string]any{"type": "array"}}))}),
				},
			},
			"/api/routing": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "List per-inbound routing and WireGuard PBR rules",
					"operationId": "listRoutingRules",
					"responses":   withStd(map[string]any{"200": okJSON("Routing rules", objSchema(map[string]any{"rules": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Outbounds & Routing"},
					"summary":     "Create a per-inbound routing rule",
					"operationId": "createRoutingRule",
					"requestBody": jsonBody(objSchema(map[string]any{"node_id": map[string]any{"type": "integer"}, "inbound_id": map[string]any{"type": "integer"}, "use_warp": map[string]any{"type": "boolean"}}, "node_id", "inbound_id")),
					"responses":   withStd(map[string]any{"201": okJSON("Created rule", objSchema(map[string]any{"rule": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/migration/preview": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Migration"},
					"summary":     "Upload and inspect an external panel database export before importing",
					"operationId": "migrationPreview",
					"responses":   withStd(map[string]any{"200": okJSON("Preview summary", objSchema(map[string]any{"preview_id": map[string]any{"type": "string"}, "stats": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/migration/execute": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Migration"},
					"summary":     "Execute a previewed migration into MixGate and sync target nodes",
					"operationId": "migrationExecute",
					"requestBody": jsonBody(objSchema(map[string]any{"preview_id": map[string]any{"type": "string"}, "target_node_id": map[string]any{"type": "integer"}, "conflict_policy": map[string]any{"type": "string", "enum": []string{"skip", "merge", "overwrite"}}}, "preview_id", "target_node_id")),
					"responses":   withStd(map[string]any{"200": okJSON("Migration report", objSchema(map[string]any{"report": map[string]any{"type": "object"}}))}),
				},
			},
			"/api/settings/backup": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Get backup encryption status and scheduled backup metadata",
					"operationId": "getBackupInfo",
					"responses":   withStd(map[string]any{"200": okJSON("Backup metadata", objSchema(map[string]any{"has_passphrase": map[string]any{"type": "boolean"}}))}),
				},
			},
			"/api/settings/backup/download": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Download an AES-256-GCM encrypted backup bundle (.mgbak); requires step-up re-authentication",
					"operationId": "downloadBackup",
					"parameters": []map[string]any{
						{"name": "X-Step-Up-Password", "in": "header", "required": true, "description": "Fresh step-up re-authentication: current admin password", "schema": map[string]any{"type": "string"}},
						{"name": "X-Step-Up-TOTP", "in": "header", "required": false, "description": "Fresh step-up 2FA code, required when TOTP is enabled for the admin", "schema": map[string]any{"type": "string"}},
					},

					"responses": withStd(map[string]any{"200": map[string]any{"description": "Encrypted backup binary stream"}}),
				},
			},
			"/api/settings/backup/restore": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Restore an encrypted .mgbak bundle with passphrase; requires step-up re-authentication",
					"operationId": "restoreBackup",
					"parameters": []map[string]any{
						{"name": "X-Step-Up-Password", "in": "header", "required": true, "description": "Fresh step-up re-authentication: current admin password", "schema": map[string]any{"type": "string"}},
						{"name": "X-Step-Up-TOTP", "in": "header", "required": false, "description": "Fresh step-up 2FA code, required when TOTP is enabled for the admin", "schema": map[string]any{"type": "string"}},
					},

					"responses": withStd(map[string]any{"200": okJSON("Restore complete", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/settings/telegram/backup-now": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Backups & Telegram"},
					"summary":     "Immediately generate and send a passphrase-encrypted backup bundle to Telegram admins; requires step-up re-authentication and a configured backup passphrase",
					"operationId": "telegramBackupNow",
					"parameters": []map[string]any{
						{"name": "X-Step-Up-Password", "in": "header", "required": true, "description": "Fresh step-up re-authentication: current admin password", "schema": map[string]any{"type": "string"}},
						{"name": "X-Step-Up-TOTP", "in": "header", "required": false, "description": "Fresh step-up 2FA code, required when TOTP is enabled for the admin", "schema": map[string]any{"type": "string"}},
					},

					"responses": withStd(map[string]any{"200": okJSON("Backup sent", objSchema(map[string]any{"status": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/bot/status": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get integrated sales bot process status, runtime PID, and health",
					"operationId": "getBotLauncherStatus",
					"responses":   withStd(map[string]any{"200": okJSON("Bot status", objSchema(map[string]any{"installed": map[string]any{"type": "boolean"}, "running": map[string]any{"type": "boolean"}}))}),
				},
			},
			"/api/api-keys": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List scoped Bot API keys and rate limits",
					"operationId": "listBotApiKeys",
					"responses":   withStd(map[string]any{"200": okJSON("API keys", objSchema(map[string]any{"keys": map[string]any{"type": "array"}}))}),
				},
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Create a new scoped Bot API key (mgapi_...)",
					"operationId": "createBotApiKey",
					"requestBody": jsonBody(objSchema(map[string]any{"name": map[string]any{"type": "string"}, "scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "rate_limit_rpm": map[string]any{"type": "integer"}}, "name")),
					"responses":   withStd(map[string]any{"201": okJSON("Created API key", objSchema(map[string]any{"raw_key": map[string]any{"type": "string"}}))}),
				},
			},
			"/api/v1/info": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get cluster status and traffic summary",
					"operationId": "getClusterInfo",
					"x-scope":     ScopeInfoRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Cluster overview", map[string]any{"$ref": "#/components/schemas/ClusterInfoResponse"}),
					}),
				},
			},
			"/api/v1/nodes": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List accessible node_mix, mixel, and node_panels",
					"operationId": "listNodes",
					"x-scope":     ScopeNodesRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Accessible nodes and panels", map[string]any{"$ref": "#/components/schemas/NodesListResponse"}),
					}),
				},
			},
			"/api/v1/inbounds": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List accessible VPN/proxy inbounds",
					"operationId": "listInbounds",
					"x-scope":     ScopeInboundsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Inbound list", objSchema(map[string]any{
							"inbounds": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/InboundSummary"}},
						}, "inbounds")),
					}),
				},
			},
			"/api/v1/groups": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List client groups",
					"operationId": "listClientGroupsPublic",
					"x-scope":     ScopeClientsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Client group list", objSchema(map[string]any{
							"groups": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						}, "groups")),
					}),
				},
			},
			"/api/v1/clients": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Query clients with optional filters",
					"operationId": "listClients",
					"x-scope":     ScopeClientsRead,
					"parameters": []map[string]any{
						{"name": "search", "in": "query", "schema": map[string]any{"type": "string"}, "description": "Filter by client name or inbound tag"},
						{"name": "status", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"active", "disabled", "online", "on_hold"}}},
						{"name": "node_id", "in": "query", "schema": map[string]any{"type": "integer", "format": "int64"}},
						{"name": "inbound_id", "in": "query", "schema": map[string]any{"type": "integer", "format": "int64"}},
						{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "default": 100, "maximum": 1000}},
						{"name": "offset", "in": "query", "schema": map[string]any{"type": "integer", "default": 0, "minimum": 0}},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Paginated client list", objSchema(map[string]any{
							"clients": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Client"}},
							"total":   map[string]any{"type": "integer"},
							"limit":   map[string]any{"type": "integer"},
							"offset":  map[string]any{"type": "integer"},
						}, "clients", "total")),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Create a new VPN client via Bot API",
					"operationId": "createClient",
					"x-scope":     ScopeClientsWrite,
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateClientRequest"}),
					"responses": withStd(map[string]any{
						"201": okJSON("Created client", objSchema(map[string]any{
							"client":               map[string]any{"$ref": "#/components/schemas/Client"},
							"remote_binding":       map[string]any{"type": "string"},
							"remote_binding_error": map[string]any{"type": "string"},
						}, "client")),
						"400": errResp("Invalid request payload"),
						"404": errResp("Target inbound not found"),
					}),
				},
			},
			"/api/v1/clients/by-name/{name}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get client by exact name or email",
					"operationId": "getClientByName",
					"x-scope":     ScopeClientsRead,
					"parameters": []map[string]any{
						{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
					},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Get client by ID",
					"operationId": "getClient",
					"x-scope":     ScopeClientsRead,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client record", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"404": errResp("Client not found"),
					}),
				},
				"patch": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Update client limits, expiry, or status",
					"operationId": "updateClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/UpdateClientRequest"}),
					"responses": withStd(map[string]any{
						"200": okJSON("Updated client", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"400": errResp("Invalid update payload"),
						"404": errResp("Client not found"),
					}),
				},
				"delete": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Delete a client",
					"operationId": "deleteClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Client deleted", objSchema(map[string]any{"status": map[string]any{"type": "string", "example": "deleted"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/renew": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Renew a client by adding traffic, extending expiry days, and optionally resetting usage",
					"operationId": "renewClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(objSchema(map[string]any{
						"add_traffic_bytes":   map[string]any{"type": "integer", "format": "int64"},
						"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
						"add_days":            map[string]any{"type": "integer"},
						"expiry_time":         map[string]any{"type": "string", "format": "date-time"},
						"reset_traffic":       map[string]any{"type": "boolean"},
						"enabled":             map[string]any{"type": "boolean"},
					})),
					"responses": withStd(map[string]any{
						"200": okJSON("Renewed client", objSchema(map[string]any{"client": map[string]any{"$ref": "#/components/schemas/Client"}}, "client")),
						"400": errResp("Invalid renew payload"),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/reset-traffic": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Reset client consumed traffic to zero",
					"operationId": "resetClientTraffic",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Traffic reset", objSchema(map[string]any{"status": map[string]any{"type": "string", "example": "reset"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/toggle": map[string]any{
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Toggle client enabled/disabled state",
					"operationId": "toggleClient",
					"x-scope":     ScopeClientsWrite,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("New enabled state", objSchema(map[string]any{"enabled": map[string]any{"type": "boolean"}})),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/clients/{id}/export": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Export subscription link, WireGuard .conf files, share URIs, and QR payloads",
					"operationId": "exportClient",
					"x-scope":     ScopeClientsRead,
					"parameters":  []map[string]any{idParam},
					"responses": withStd(map[string]any{
						"200": okJSON("Exported client bundle", map[string]any{"$ref": "#/components/schemas/ClientExportResponse"}),
						"404": errResp("Client not found"),
					}),
				},
			},
			"/api/v1/tunnels": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List Iran-to-Foreign tunnels with engine, latency, and packet loss",
					"operationId": "listTunnels",
					"x-scope":     ScopeTunnelsRead,
					"responses": withStd(map[string]any{
						"200": okJSON("Tunnel list", objSchema(map[string]any{
							"tunnels": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}},
						}, "tunnels")),
					}),
				},
			},
			"/api/v1/admins": map[string]any{
				"get": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "List panel admins and resellers (Super-Admin keys only)",
					"operationId": "listAdmins",
					"x-scope":     ScopeAdminsWrite,
					"responses": withStd(map[string]any{
						"200": okJSON("Admin list", objSchema(map[string]any{
							"admins": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Admin"}},
						}, "admins")),
					}),
				},
				"post": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Create a reseller admin account (Super-Admin keys only)",
					"operationId": "createAdmin",
					"x-scope":     ScopeAdminsWrite,
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/CreateAdminRequest"}),
					"responses": withStd(map[string]any{
						"201": okJSON("Created reseller admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}, "admin")),
						"400": errResp("Validation failed"),
						"409": errResp("Duplicate username or custom path"),
					}),
				},
			},
			"/api/v1/admins/{id}": map[string]any{
				"patch": map[string]any{
					"tags":        []string{"Public Bot API v1"},
					"summary":     "Update reseller quotas, permissions, or status (Super-Admin keys only)",
					"operationId": "updateAdmin",
					"x-scope":     ScopeAdminsWrite,
					"parameters":  []map[string]any{idParam},
					"requestBody": jsonBody(map[string]any{"$ref": "#/components/schemas/UpdateAdminRequest"}),
					"responses": withStd(map[string]any{
						"200": okJSON("Updated reseller admin", objSchema(map[string]any{"admin": map[string]any{"$ref": "#/components/schemas/Admin"}}, "admin")),
						"400": errResp("Invalid update payload"),
						"404": errResp("Admin not found"),
						"409": errResp("Custom path already exists"),
					}),
				},
			},
		},
		"webhooks": webhooksMap,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"ApiKeyHeader": map[string]any{
					"type":        "apiKey",
					"in":          "header",
					"name":        "X-API-Key",
					"description": "MixGate Bot API key prefixed with `mgapi_`",
				},
				"BearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "mgapi_<token>",
					"description":  "Bearer token authentication with `mgapi_` key",
				},
				"SessionCookie": map[string]any{
					"type":        "apiKey",
					"in":          "cookie",
					"name":        "mixgate_session",
					"description": "HttpOnly JWT session cookie paired with X-CSRF-Token header for panel administration routes",
				},
			},
			"schemas": map[string]any{
				"ErrorResponse": objSchema(map[string]any{
					"error":          map[string]any{"type": "string"},
					"code":           map[string]any{"type": "string"},
					"required_scope": map[string]any{"type": "string"},
				}, "error", "code"),
				"DashboardInfo": objSchema(map[string]any{
					"master_version":      map[string]any{"type": "string", "example": "v" + config.Version},
					"db_engine":           map[string]any{"type": "string", "enum": []string{"sqlite", "postgres"}},
					"panel_uptime_sec":    map[string]any{"type": "integer", "format": "int64"},
					"panel_ram_bytes":     map[string]any{"type": "integer", "format": "int64"},
					"panel_goroutines":    map[string]any{"type": "integer"},
					"window":              map[string]any{"type": "string", "enum": []string{"2m", "10m", "30m", "1h", "24h"}},
					"total_users":         map[string]any{"type": "integer"},
					"online_users":        map[string]any{"type": "integer"},
					"total_traffic_bytes": map[string]any{"type": "integer", "format": "int64"},
					"online_nodes":        map[string]any{"type": "integer"},
					"total_nodes":         map[string]any{"type": "integer"},
					"nodes":               map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/NodeServer"}},
					"tunnels":             map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Tunnel"}},
				}),
				"NodeServer": objSchema(map[string]any{
					"id":               map[string]any{"type": "integer", "format": "int64"},
					"name":             map[string]any{"type": "string"},
					"host":             map[string]any{"type": "string"},
					"node_role":        map[string]any{"type": "string", "enum": []string{"node_mix", "mixel"}},
					"agent_version":    map[string]any{"type": "string"},
					"status":           map[string]any{"type": "string", "enum": []string{"online", "offline"}},
					"cpu_usage":        map[string]any{"type": "number"},
					"cpu_cores":        map[string]any{"type": "integer"},
					"cpu_threads":      map[string]any{"type": "integer"},
					"cpu_ghz":          map[string]any{"type": "number"},
					"ram_usage":        map[string]any{"type": "number"},
					"ram_used_bytes":   map[string]any{"type": "integer", "format": "int64"},
					"ram_total_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"swap_used_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"swap_total_bytes": map[string]any{"type": "integer", "format": "int64"},
					"swap_percent":     map[string]any{"type": "number"},
					"disk_used_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"disk_total_bytes": map[string]any{"type": "integer", "format": "int64"},
					"disk_free_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"os_uptime_sec":    map[string]any{"type": "integer", "format": "int64"},
					"xray_uptime_sec":  map[string]any{"type": "integer", "format": "int64"},
					"engine_status":    map[string]any{"type": "object"},
				}),
				"XrayMetricsSnapshot": objSchema(map[string]any{
					"node_id":      map[string]any{"type": "integer", "format": "int64"},
					"node_name":    map[string]any{"type": "string"},
					"core":         map[string]any{"type": "object"},
					"inbounds":     map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"outbounds":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"collected_at": map[string]any{"type": "string", "format": "date-time"},
				}),
				"ClusterInfoResponse": objSchema(map[string]any{
					"version":             map[string]any{"type": "string", "example": config.Version},
					"total_users":         map[string]any{"type": "integer"},
					"online_users":        map[string]any{"type": "integer"},
					"deleted_clients":     map[string]any{"type": "integer"},
					"total_traffic_bytes": map[string]any{"type": "integer", "format": "int64"},
					"nodes_total":         map[string]any{"type": "integer"},
					"nodes_online":        map[string]any{"type": "integer"},
					"node_panels_total":   map[string]any{"type": "integer"},
					"node_panels_online":  map[string]any{"type": "integer"},
					"tunnels":             objSchema(map[string]any{"up": map[string]any{"type": "integer"}, "degraded": map[string]any{"type": "integer"}, "down": map[string]any{"type": "integer"}}),
					"servers":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "version", "total_users", "online_users", "total_traffic_bytes"),
				"NodesListResponse": objSchema(map[string]any{
					"node_mix":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"mixel":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"node_panels": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "node_mix", "mixel", "node_panels"),
				"InboundSummary": objSchema(map[string]any{
					"id":                    map[string]any{"type": "integer", "format": "int64"},
					"tag":                   map[string]any{"type": "string"},
					"remark":                map[string]any{"type": "string"},
					"protocol":              map[string]any{"type": "string"},
					"engine":                map[string]any{"type": "string"},
					"node_id":               map[string]any{"type": "integer", "format": "int64"},
					"node_name":             map[string]any{"type": "string"},
					"listen_port":           map[string]any{"type": "integer"},
					"sub_order":             map[string]any{"type": "integer"},
					"rx_rate":               map[string]any{"type": "integer", "format": "int64"},
					"tx_rate":               map[string]any{"type": "integer", "format": "int64"},
					"enabled":               map[string]any{"type": "boolean"},
					"client_count":          map[string]any{"type": "integer"},
					"client_stats":          map[string]any{"type": "object"},
					"active_clients":        map[string]any{"type": "integer"},
					"traffic_coefficient":   map[string]any{"type": "number", "default": 1, "exclusiveMinimum": 0, "maximum": 10, "description": "Traffic coefficient rule: effective_coefficient = traffic_coefficient (base, default 1, >0 and <=10) multiplied by the MAX gaming_dup_factor among enabled tunnels linked to this inbound with gaming_stability on (factor 1 when none). Multiple gaming tunnels never stack or multiply; usage accounting applies the effective coefficient exactly once per inbound traffic delta."},
					"effective_coefficient": map[string]any{"type": "number", "description": "Base traffic_coefficient times the maximum gaming factor of enabled linked gaming tunnels (max wins, never stacked); applied exactly once in accounting."},
					"coefficient_source":    map[string]any{"type": "string", "example": "gaming_x2:tehran-gaming", "description": "Empty when no gaming tunnel raises the coefficient; otherwise gaming_x<factor>:<tunnel name>."},
				}, "id", "tag", "protocol", "node_id", "listen_port", "enabled", "traffic_coefficient", "effective_coefficient", "coefficient_source"),
				"Client": objSchema(map[string]any{
					"id":                   map[string]any{"type": "integer", "format": "int64"},
					"name":                 map[string]any{"type": "string"},
					"admin_id":             map[string]any{"type": "integer", "format": "int64"},
					"inbound_id":           map[string]any{"type": "integer", "format": "int64"},
					"inbound_tag":          map[string]any{"type": "string"},
					"protocol":             map[string]any{"type": "string"},
					"node_id":              map[string]any{"type": "integer", "format": "int64"},
					"node_name":            map[string]any{"type": "string"},
					"sub_token":            map[string]any{"type": "string"},
					"sub_url":              map[string]any{"type": "string", "format": "uri"},
					"status":               map[string]any{"type": "string", "enum": []string{"active", "on_hold", "expired", "depleted", "disabled"}},
					"enabled":              map[string]any{"type": "boolean"},
					"online":               map[string]any{"type": "boolean"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"traffic_used_bytes":   map[string]any{"type": "integer", "format": "int64"},
					"remaining_bytes":      map[string]any{"type": "integer", "format": "int64"},
					"expiry_time":          map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
					"remaining_days":       map[string]any{"type": "integer", "format": "int64"},
					"on_hold":              map[string]any{"type": "boolean"},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
					"max_devices":          map[string]any{"type": "integer"},
					"created_at":           map[string]any{"type": "string", "format": "date-time"},
				}, "id", "name", "inbound_id", "sub_url", "status", "enabled"),
				"CreateClientRequest": objSchema(map[string]any{
					"inbound_id":           map[string]any{"type": "integer", "format": "int64", "example": 1},
					"inbound_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"name":                 map[string]any{"type": "string", "example": "tg_user_1042"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64", "example": int64(53687091200)},
					"expiry_time":          map[string]any{"type": "string", "format": "date-time", "example": "2027-01-20T00:00:00Z"},
					"on_hold":              map[string]any{"type": "boolean", "default": false},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64", "example": 2592000},
					"max_devices":          map[string]any{"type": "integer", "default": 1, "minimum": 1, "maximum": 10},
					"enabled":              map[string]any{"type": "boolean", "default": true},
				}, "inbound_id", "name"),
				"UpdateClientRequest": objSchema(map[string]any{
					"name":                 map[string]any{"type": "string"},
					"traffic_limit_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"expiry_time":          map[string]any{"type": "string", "format": "date-time"},
					"on_hold":              map[string]any{"type": "boolean"},
					"on_hold_duration_sec": map[string]any{"type": "integer", "format": "int64"},
					"max_devices":          map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
					"enabled":              map[string]any{"type": "boolean"},
				}),
				"ClientExportResponse": objSchema(map[string]any{
					"client_id":    map[string]any{"type": "integer", "format": "int64"},
					"protocol":     map[string]any{"type": "string"},
					"sub_url":      map[string]any{"type": "string", "format": "uri"},
					"sub_page_url": map[string]any{"type": "string", "format": "uri"},
					"share_uris":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"conf_files":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"qr_payloads":  map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}, "client_id", "protocol", "sub_url", "share_uris", "conf_files", "qr_payloads"),
				"CreateTunnelRequest": objSchema(map[string]any{
					"name":                map[string]any{"type": "string", "example": "tehran-to-frankfurt"},
					"iran_node_id":        map[string]any{"type": "integer", "format": "int64"},
					"foreign_node_id":     map[string]any{"type": "integer", "format": "int64"},
					"inbound_id":          map[string]any{"type": "integer", "format": "int64", "description": "Legacy single-inbound link; mirrors the first entry of inbounds when both are sent."},
					"inbounds":            map[string]any{"type": "array", "description": "All inbounds forwarded over this single tunnel transport; each entry listens on listen_port on the Iran relay and delivers to target_port on the foreign node. Legacy inbound_id/inbound_tag/inbound_protocol mirror the first entry.", "items": objSchema(map[string]any{"inbound_id": map[string]any{"type": "integer", "format": "int64"}, "inbound_tag": map[string]any{"type": "string"}, "inbound_protocol": map[string]any{"type": "string"}, "domain": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "target_port": map[string]any{"type": "integer"}}, "inbound_id", "inbound_tag", "inbound_protocol", "domain", "listen_port", "target_port")},
					"engine":              map[string]any{"type": "string", "enum": []string{"native", "backhaul", "rathole", "gost", "udp2raw"}, "default": "native"},
					"mode":                map[string]any{"type": "string", "example": "tcpmux"},
					"carry_tcp":           map[string]any{"type": "boolean", "default": true},
					"carry_udp":           map[string]any{"type": "boolean", "default": false},
					"preset":              map[string]any{"type": "string", "enum": []string{"balanced", "turbo", "aggressive", "throughput"}},
					"listen_port":         map[string]any{"type": "integer"},
					"target_port":         map[string]any{"type": "integer"},
					"transport_port":      map[string]any{"type": "integer"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"fallback_mode":       map[string]any{"type": "string"},
					"auto_create_host":    map[string]any{"type": "boolean"},
					"gaming_stability":    map[string]any{"type": "boolean", "default": false, "description": "Packet duplication for udp2raw FakeTCP and native raw UDP tunnels; roughly multiplies tunnel bandwidth by gaming_dup_factor and raises each linked inbound effective_coefficient to base times the maximum gaming factor across enabled linked gaming tunnels (max wins, never stacked, accounted exactly once)"},
					"gaming_dup_factor":   map[string]any{"type": "integer", "enum": []int{0, 2, 3}},
				}, "name", "iran_node_id", "foreign_node_id"),
				"Tunnel": objSchema(map[string]any{
					"id":                  map[string]any{"type": "integer", "format": "int64"},
					"name":                map[string]any{"type": "string"},
					"iran_node_id":        map[string]any{"type": "integer", "format": "int64"},
					"foreign_node_id":     map[string]any{"type": "integer", "format": "int64"},
					"inbound_id":          map[string]any{"type": []string{"integer", "null"}, "format": "int64", "description": "Legacy first linked inbound, kept for compatibility."},
					"inbound_tag":         map[string]any{"type": "string"},
					"inbound_protocol":    map[string]any{"type": "string"},
					"inbounds":            map[string]any{"type": "array", "description": "All inbounds forwarded over this single tunnel transport; each entry listens on listen_port on the Iran relay and delivers to target_port on the foreign node. Legacy inbound_id/inbound_tag/inbound_protocol mirror the first entry.", "items": objSchema(map[string]any{"inbound_id": map[string]any{"type": "integer", "format": "int64"}, "inbound_tag": map[string]any{"type": "string"}, "inbound_protocol": map[string]any{"type": "string"}, "domain": map[string]any{"type": "string"}, "listen_port": map[string]any{"type": "integer"}, "target_port": map[string]any{"type": "integer"}}, "inbound_id", "inbound_tag", "inbound_protocol", "domain", "listen_port", "target_port")},
					"engine":              map[string]any{"type": "string", "enum": []string{"native", "backhaul", "rathole", "gost", "udp2raw"}},
					"mode":                map[string]any{"type": "string"},
					"listen_port":         map[string]any{"type": "integer"},
					"target_port":         map[string]any{"type": "integer"},
					"transport_port":      map[string]any{"type": "integer"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"status":              map[string]any{"type": "string", "enum": []string{"up", "degraded", "down", "pending"}},
					"latency_ms":          map[string]any{"type": "number"},
					"packet_loss":         map[string]any{"type": "number"},
					"rx_bytes":            map[string]any{"type": "integer", "format": "int64"},
					"tx_bytes":            map[string]any{"type": "integer", "format": "int64"},
					"active_conns":        map[string]any{"type": "integer"},
					"iran_error":          map[string]any{"type": "string"},
					"foreign_error":       map[string]any{"type": "string"},
					"enabled":             map[string]any{"type": "boolean"},
				}, "id", "name", "engine", "mode", "status", "latency_ms"),
				"TunnelTestResponse": objSchema(map[string]any{
					"reachable":        map[string]any{"type": "boolean"},
					"target_port_open": map[string]any{"type": "boolean"},
					"latency_ms":       map[string]any{"type": "number"},
					"packet_loss":      map[string]any{"type": "number"},
					"iran_error":       map[string]any{"type": "string"},
					"foreign_error":    map[string]any{"type": "string"},
					"required_ports":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"detail":           map[string]any{"type": "string"},
				}),
				"AdminPermissions": objSchema(map[string]any{
					"allowed_nodes":        map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"allowed_inbounds":     map[string]any{"type": "array", "items": map[string]any{"type": "integer", "format": "int64"}},
					"can_create_client":    map[string]any{"type": "boolean"},
					"can_edit_client":      map[string]any{"type": "boolean"},
					"can_delete_client":    map[string]any{"type": "boolean"},
					"can_manage_nodes":     map[string]any{"type": "boolean"},
					"can_view_stats":       map[string]any{"type": "boolean"},
					"can_manage_inbounds":  map[string]any{"type": "boolean"},
					"can_manage_hosts":     map[string]any{"type": "boolean"},
					"can_manage_outbounds": map[string]any{"type": "boolean"},
					"can_manage_routing":   map[string]any{"type": "boolean"},
					"can_view_docs":        map[string]any{"type": "boolean"},
				}),
				"Admin": objSchema(map[string]any{
					"id":                  map[string]any{"type": "integer", "format": "int64"},
					"username":            map[string]any{"type": "string"},
					"role":                map[string]any{"type": "string", "enum": []string{"super_admin", "reseller"}},
					"custom_path":         map[string]any{"type": "string"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"traffic_used_bytes":  map[string]any{"type": "integer", "format": "int64"},
					"max_clients":         map[string]any{"type": "integer", "format": "int64"},
					"client_count":        map[string]any{"type": "integer", "format": "int64"},
					"expires_at":          map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean"},
				}, "id", "username", "role", "custom_path", "enabled"),
				"CreateAdminRequest": objSchema(map[string]any{
					"username":            map[string]any{"type": "string", "example": "reseller_bot"},
					"password":            map[string]any{"type": "string", "example": "StrongResellerPass!23"},
					"custom_path":         map[string]any{"type": "string", "example": "/reseller-bot"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64", "example": int64(1099511627776)},
					"max_clients":         map[string]any{"type": "integer", "format": "int64", "example": 100},
					"expires_at":          map[string]any{"type": "string", "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean", "default": true},
				}, "username", "password", "custom_path"),
				"UpdateAdminRequest": objSchema(map[string]any{
					"custom_path":         map[string]any{"type": "string"},
					"permissions":         map[string]any{"$ref": "#/components/schemas/AdminPermissions"},
					"traffic_limit_bytes": map[string]any{"type": "integer", "format": "int64"},
					"max_clients":         map[string]any{"type": "integer", "format": "int64"},
					"expires_at":          map[string]any{"type": "string", "format": "date-time"},
					"enabled":             map[string]any{"type": "boolean"},
					"password":            map[string]any{"type": "string"},
				}),
				"WebhookPayload": objSchema(map[string]any{
					"event":     map[string]any{"type": "string", "enum": events.AllTypes},
					"title":     map[string]any{"type": "string"},
					"message":   map[string]any{"type": "string"},
					"data":      map[string]any{"type": "object"},
					"timestamp": map[string]any{"type": "string", "format": "date-time"},
				}, "event", "title", "message", "data", "timestamp"),
			},
		},
	}

	genericOperation := func(tag string, summary string, operationID string, hasBody bool) map[string]any {
		operation := map[string]any{
			"tags":        []string{tag},
			"summary":     summary,
			"operationId": operationID,
			"responses": withStd(map[string]any{
				"200": okJSON("Successful response", map[string]any{"type": "object", "additionalProperties": true}),
				"201": okJSON("Created response", map[string]any{"type": "object", "additionalProperties": true}),
				"400": errResp("Validation failed"),
				"404": errResp("Resource not found"),
				"409": errResp("Conflict"),
			}),
		}
		if hasBody {
			operation["requestBody"] = jsonBody(map[string]any{"type": "object", "additionalProperties": true})
		}
		return operation
	}
	additionalPaths := map[string]map[string]any{
		"/api/admins": {
			"get":  genericOperation("Auth & 2FA", "List panel admins", "panelListAdmins", false),
			"post": genericOperation("Auth & 2FA", "Create panel admin", "panelCreateAdmin", true),
		},
		"/api/admins/{id}": {
			"put":    genericOperation("Auth & 2FA", "Update panel admin", "panelUpdateAdmin", true),
			"delete": genericOperation("Auth & 2FA", "Delete panel admin", "panelDeleteAdmin", false),
		},
		"/api/admins/{id}/password": {
			"post": genericOperation("Auth & 2FA", "Reset panel admin password", "panelResetAdminPassword", true),
		},
		"/api/api-keys/{id}": {
			"patch":  genericOperation("Public Bot API v1", "Update API key", "panelUpdateAPIKeyPatch", true),
			"put":    genericOperation("Public Bot API v1", "Update API key", "panelUpdateAPIKeyPut", true),
			"delete": genericOperation("Public Bot API v1", "Delete API key", "panelDeleteAPIKey", false),
		},
		"/api/audit-logs": {
			"get": genericOperation("Dashboard & System", "List audit logs", "panelListAuditLogs", false),
		},
		"/api/auth/password": {
			"post": genericOperation("Auth & 2FA", "Change own password", "authChangePassword", true),
		},
		"/api/bot/action": {
			"post": genericOperation("Backups & Telegram", "Run sales bot service action", "botAction", true),
		},
		"/api/bot/config": {
			"put": genericOperation("Backups & Telegram", "Update sales bot configuration", "botUpdateConfig", true),
		},
		"/api/bot/install": {
			"post": genericOperation("Backups & Telegram", "Install sales bot", "botInstall", true),
		},
		"/api/bot/logs": {
			"get": genericOperation("Backups & Telegram", "Read sales bot logs", "botLogs", false),
		},
		"/api/client-groups/{id}": {
			"patch":  genericOperation("Clients & Groups", "Update client group", "panelUpdateClientGroupPatch", true),
			"put":    genericOperation("Clients & Groups", "Update client group", "panelUpdateClientGroupPut", true),
			"delete": genericOperation("Clients & Groups", "Delete client group", "panelDeleteClientGroup", false),
		},
		"/api/clients/bulk-create": {
			"post": genericOperation("Clients & Groups", "Bulk create clients", "panelBulkCreateClients", true),
		},
		"/api/clients/{id}": {
			"get":    genericOperation("Clients & Groups", "Get client", "panelGetClient", false),
			"patch":  genericOperation("Clients & Groups", "Update client", "panelUpdateClientPatch", true),
			"put":    genericOperation("Clients & Groups", "Update client", "panelUpdateClientPut", true),
			"delete": genericOperation("Clients & Groups", "Delete client", "panelDeleteClient", false),
		},
		"/api/clients/{id}/reset-traffic": {
			"post": genericOperation("Clients & Groups", "Reset client traffic", "panelResetClientTraffic", false),
		},
		"/api/clients/{id}/toggle": {
			"post": genericOperation("Clients & Groups", "Toggle client", "panelToggleClient", false),
		},
		"/api/dashboard/stats": {
			"get": genericOperation("Dashboard & System", "Get dashboard statistics", "panelDashboardStats", false),
		},
		"/api/federation-keys": {
			"get":  genericOperation("Public Bot API v1", "List federation keys", "panelListFederationKeys", false),
			"post": genericOperation("Public Bot API v1", "Create federation key", "panelCreateFederationKey", true),
		},
		"/api/federation-keys/{id}": {
			"patch":  genericOperation("Public Bot API v1", "Update federation key", "panelUpdateFederationKey", true),
			"delete": genericOperation("Public Bot API v1", "Delete federation key", "panelDeleteFederationKey", false),
		},
		"/api/federation/status": {
			"get": genericOperation("Public Bot API v1", "Get federation status", "federationStatus", false),
		},
		"/api/federation/inbounds": {
			"get":  genericOperation("Inbounds & Auto-Config", "List federation inbounds", "federationListInbounds", false),
			"post": genericOperation("Inbounds & Auto-Config", "Create federation inbound", "federationCreateInbound", true),
		},
		"/api/federation/inbounds/{id}": {
			"patch":  genericOperation("Inbounds & Auto-Config", "Update federation inbound", "federationUpdateInbound", true),
			"delete": genericOperation("Inbounds & Auto-Config", "Delete federation inbound", "federationDeleteInbound", false),
		},
		"/api/federation/inbounds/{id}/toggle": {
			"post": genericOperation("Inbounds & Auto-Config", "Toggle federation inbound", "federationToggleInbound", false),
		},
		"/api/federation/clients": {
			"get":  genericOperation("Clients & Groups", "List federation clients", "federationListClients", false),
			"post": genericOperation("Clients & Groups", "Create federation client", "federationCreateClient", true),
		},
		"/api/federation/clients/{id}": {
			"patch":  genericOperation("Clients & Groups", "Update federation client", "federationUpdateClient", true),
			"delete": genericOperation("Clients & Groups", "Delete federation client", "federationDeleteClient", false),
		},
		"/api/federation/clients/{id}/export": {
			"get": genericOperation("Clients & Groups", "Export federation client", "federationExportClient", false),
		},
		"/api/federation/clients/{id}/reset-traffic": {
			"post": genericOperation("Clients & Groups", "Reset federation client traffic", "federationResetClientTraffic", false),
		},
		"/api/federation/clients/{id}/toggle": {
			"post": genericOperation("Clients & Groups", "Toggle federation client", "federationToggleClient", false),
		},
		"/api/federation/hosts": {
			"get":  genericOperation("Hosts", "List federation hosts", "federationListHosts", false),
			"post": genericOperation("Hosts", "Create federation host", "federationCreateHost", true),
		},
		"/api/federation/hosts/{id}": {
			"patch":  genericOperation("Hosts", "Update federation host", "federationUpdateHost", true),
			"delete": genericOperation("Hosts", "Delete federation host", "federationDeleteHost", false),
		},
		"/api/health": {
			"get": genericOperation("Dashboard & System", "Panel health check", "panelHealth", false),
		},
		"/api/hosts/reorder": {
			"post": genericOperation("Hosts", "Reorder inbound hosts", "panelReorderHosts", true),
		},
		"/api/hosts/{id}/toggle": {
			"post": genericOperation("Hosts", "Toggle inbound host", "panelToggleHost", false),
		},
		"/api/inbounds/keygen": {
			"post": genericOperation("Inbounds & Auto-Config", "Generate inbound key material", "panelInboundKeygen", true),
		},
		"/api/inbounds/{id}/reset-traffic": {
			"post": genericOperation("Inbounds & Auto-Config", "Reset inbound traffic", "panelResetInboundTraffic", false),
		},
		"/api/openapi.json": {
			"get": genericOperation("Dashboard & System", "Get OpenAPI specification", "panelOpenAPI", false),
		},
		"/api/outbounds/import": {
			"post": genericOperation("Outbounds & Routing", "Import outbound configuration", "panelImportOutbound", true),
		},
		"/api/outbounds/import/preview": {
			"post": genericOperation("Outbounds & Routing", "Preview outbound import", "panelPreviewOutboundImport", true),
		},
		"/api/outbounds/parse-uri": {
			"post": genericOperation("Outbounds & Routing", "Parse outbound URI or WireGuard config", "panelParseOutboundURI", true),
		},
		"/api/outbounds/warp-register": {
			"post": genericOperation("Outbounds & Routing", "Register Cloudflare WARP outbound", "panelRegisterWARP", true),
		},
		"/api/outbounds/{id}": {
			"patch":  genericOperation("Outbounds & Routing", "Update outbound", "panelUpdateOutboundPatch", true),
			"put":    genericOperation("Outbounds & Routing", "Update outbound", "panelUpdateOutboundPut", true),
			"delete": genericOperation("Outbounds & Routing", "Delete outbound", "panelDeleteOutbound", false),
		},
		"/api/outbounds/{id}/test": {
			"post": genericOperation("Outbounds & Routing", "Test outbound", "panelTestOutbound", false),
		},
		"/api/routing/{id}": {
			"patch":  genericOperation("Outbounds & Routing", "Update routing rule", "panelUpdateRoutingPatch", true),
			"put":    genericOperation("Outbounds & Routing", "Update routing rule", "panelUpdateRoutingPut", true),
			"delete": genericOperation("Outbounds & Routing", "Delete routing rule", "panelDeleteRouting", false),
		},
		"/api/settings/backup/passphrase": {
			"put": genericOperation("Backups & Telegram", "Update backup passphrase", "panelUpdateBackupPassphrase", true),
		},
		"/api/settings/notifications": {
			"get": genericOperation("Backups & Telegram", "List notification logs", "panelListNotifications", false),
		},
		"/api/settings/sub-template": {
			"get":    genericOperation("Dashboard & System", "Get custom subscription template", "panelGetSubTemplate", false),
			"post":   genericOperation("Dashboard & System", "Save custom subscription template", "panelSaveSubTemplate", true),
			"delete": genericOperation("Dashboard & System", "Delete custom subscription template", "panelDeleteSubTemplate", false),
		},
		"/api/settings/sub-template/preview": {
			"get":  genericOperation("Dashboard & System", "Preview subscription template", "panelPreviewSubTemplateGet", false),
			"post": genericOperation("Dashboard & System", "Preview subscription template", "panelPreviewSubTemplatePost", true),
		},
		"/api/settings/sub-template/starter": {
			"get": genericOperation("Dashboard & System", "Download starter subscription template", "panelStarterSubTemplate", false),
		},
		"/api/settings/telegram": {
			"get": genericOperation("Backups & Telegram", "Get Telegram settings", "panelGetTelegramSettings", false),
			"put": genericOperation("Backups & Telegram", "Update Telegram settings", "panelUpdateTelegramSettings", true),
		},
		"/api/settings/telegram/send-backup": {
			"post": genericOperation("Backups & Telegram", "Send backup to Telegram", "panelTelegramSendBackup", false),
		},
		"/api/settings/telegram/test-report": {
			"post": genericOperation("Backups & Telegram", "Send Telegram test report", "panelTelegramTestReport", false),
		},
		"/api/v1/clients/{id}/{action}": {
			"get": genericOperation("Public Bot API v1", "Run client export action", "publicClientAction", false),
		},
		"/api/version": {
			"get": genericOperation("Dashboard & System", "Get panel version", "panelVersion", false),
		},
		"/api/vpn-providers": {
			"get": genericOperation("Outbounds & Routing", "List VPN providers and saved accounts", "panelListVPNProviders", false),
		},
		"/api/vpn-providers/accounts": {
			"post": genericOperation("Outbounds & Routing", "Save VPN provider account", "panelCreateVPNProviderAccount", true),
		},
		"/api/vpn-providers/accounts/{id}": {
			"delete": genericOperation("Outbounds & Routing", "Delete VPN provider account", "panelDeleteVPNProviderAccount", false),
		},
		"/api/vpn-providers/{provider}/catalog": {
			"post": genericOperation("Outbounds & Routing", "Fetch VPN provider catalog", "panelVPNProviderCatalog", true),
		},
		"/api/vpn-providers/{provider}/outbounds": {
			"post": genericOperation("Outbounds & Routing", "Create VPN provider outbounds", "panelCreateVPNProviderOutbounds", true),
		},
		"/api/bootstrap/mixel/{token}": {
			"get": genericOperation("Nodes & Tunnels", "Download mixel bootstrap script", "panelBootstrapMixel", false),
		},
		"/api/bootstrap/node/{token}": {
			"get": genericOperation("Nodes & Tunnels", "Download node bootstrap script", "panelBootstrapNode", false),
		},
		"/api/enroll": {
			"post": genericOperation("Nodes & Tunnels", "Enroll node agent", "panelEnrollAgent", true),
		},
		"/api/hosts/{id}": {
			"patch": genericOperation("Hosts", "Update inbound host", "panelUpdateHostPatch", true),
		},
		"/api/inbounds/export-links": {
			"post": genericOperation("Inbounds & Auto-Config", "Export inbound links", "panelExportInboundLinksPost", true),
		},
		"/api/inbounds/{id}": {
			"patch": genericOperation("Inbounds & Auto-Config", "Update inbound", "panelUpdateInboundPatch", true),
		},
		"/api/node-panels": {
			"get":  genericOperation("Nodes & Tunnels", "List node panels", "panelListNodePanels", false),
			"post": genericOperation("Nodes & Tunnels", "Create node panel", "panelCreateNodePanel", true),
		},
		"/api/node-panels/test": {
			"post": genericOperation("Nodes & Tunnels", "Test node panel draft", "panelTestNodePanelDraft", true),
		},
		"/api/node-panels/{id}": {
			"patch":  genericOperation("Nodes & Tunnels", "Update node panel", "panelUpdateNodePanelPatch", true),
			"put":    genericOperation("Nodes & Tunnels", "Update node panel", "panelUpdateNodePanelPut", true),
			"delete": genericOperation("Nodes & Tunnels", "Delete node panel", "panelDeleteNodePanel", false),
		},
		"/api/node-panels/{id}/clients": {
			"get":  genericOperation("Clients & Groups", "List node panel clients", "panelListNodePanelClients", false),
			"post": genericOperation("Clients & Groups", "Create node panel client", "panelCreateNodePanelClient", true),
		},
		"/api/node-panels/{id}/clients/{clientKey}": {
			"delete": genericOperation("Clients & Groups", "Delete node panel client", "panelDeleteNodePanelClient", false),
		},
		"/api/node-panels/{id}/clients/{clientKey}/export": {
			"get": genericOperation("Clients & Groups", "Export node panel client", "panelExportNodePanelClient", false),
		},
		"/api/node-panels/{id}/clients/{clientKey}/reset-traffic": {
			"post": genericOperation("Clients & Groups", "Reset node panel client traffic", "panelResetNodePanelClientTraffic", false),
		},
		"/api/node-panels/{id}/clients/{clientKey}/toggle": {
			"post": genericOperation("Clients & Groups", "Toggle node panel client", "panelToggleNodePanelClient", false),
		},
		"/api/node-panels/{id}/inbounds": {
			"get":  genericOperation("Inbounds & Auto-Config", "List node panel inbounds", "panelListNodePanelInbounds", false),
			"post": genericOperation("Inbounds & Auto-Config", "Create node panel inbound", "panelCreateNodePanelInbound", true),
		},
		"/api/node-panels/{id}/inbounds/{inboundId}": {
			"patch":  genericOperation("Inbounds & Auto-Config", "Update node panel inbound", "panelUpdateNodePanelInboundPatch", true),
			"put":    genericOperation("Inbounds & Auto-Config", "Update node panel inbound", "panelUpdateNodePanelInboundPut", true),
			"delete": genericOperation("Inbounds & Auto-Config", "Delete node panel inbound", "panelDeleteNodePanelInbound", false),
		},
		"/api/node-panels/{id}/inbounds/{inboundId}/toggle": {
			"post": genericOperation("Inbounds & Auto-Config", "Toggle node panel inbound", "panelToggleNodePanelInbound", false),
		},
		"/api/node-panels/{id}/nodes": {
			"get": genericOperation("Nodes & Tunnels", "List node panel nodes", "panelListNodePanelNodes", false),
		},
		"/api/node-panels/{id}/test": {
			"post": genericOperation("Nodes & Tunnels", "Test node panel connection", "panelTestNodePanel", false),
		},
		"/api/settings/geo/update": {
			"post": genericOperation("Dashboard & System", "Update geo data files", "panelUpdateGeoFiles", false),
		},
		"/api/settings/nginx/apply": {
			"post": genericOperation("Dashboard & System", "Apply nginx settings", "panelApplyNginxSettings", true),
		},
		"/api/settings/nginx/disable": {
			"post": genericOperation("Dashboard & System", "Disable nginx settings", "panelDisableNginxSettings", false),
		},
		"/api/settings/notifications/config": {
			"get": genericOperation("Backups & Telegram", "Get notification config", "panelGetNotifyConfig", false),
			"put": genericOperation("Backups & Telegram", "Update notification config", "panelUpdateNotifyConfig", true),
		},
		"/api/settings/notifications/test-discord": {
			"post": genericOperation("Backups & Telegram", "Send test Discord notification", "panelTestDiscordNotification", true),
		},
		"/api/settings/notifications/test-email": {
			"post": genericOperation("Backups & Telegram", "Send test email notification", "panelTestEmailNotification", true),
		},
		"/api/settings/ssl": {
			"get": genericOperation("Dashboard & System", "Get SSL settings", "panelGetSSLSettings", false),
			"put": genericOperation("Dashboard & System", "Update SSL settings", "panelUpdateSSLSettings", true),
		},
		"/api/settings/ssl-status": {
			"get": genericOperation("Dashboard & System", "Get SSL status", "panelGetSSLStatus", false),
		},
		"/api/settings/ssl/issue": {
			"post": genericOperation("Dashboard & System", "Issue ACME SSL certificate", "panelIssueACMESSL", true),
		},
		"/api/settings/ssl/upload": {
			"post": genericOperation("Dashboard & System", "Upload SSL certificate", "panelUploadSSLCert", true),
		},
		"/api/system/artifact-cache": {
			"get":    genericOperation("Dashboard & System", "List artifact cache", "panelListArtifactCache", false),
			"delete": genericOperation("Dashboard & System", "Clear artifact cache", "panelClearArtifactCache", false),
		},
		"/api/webhooks": {
			"get":  genericOperation("Webhooks", "List webhooks", "panelListWebhooks", false),
			"post": genericOperation("Webhooks", "Create webhook", "panelCreateWebhook", true),
		},
		"/api/webhooks/{id}": {
			"patch":  genericOperation("Webhooks", "Update webhook", "panelUpdateWebhookPatch", true),
			"put":    genericOperation("Webhooks", "Update webhook", "panelUpdateWebhookPut", true),
			"delete": genericOperation("Webhooks", "Delete webhook", "panelDeleteWebhook", false),
		},
		"/api/webhooks/{id}/test": {
			"post": genericOperation("Webhooks", "Test webhook delivery", "panelTestWebhook", false),
		},
	}
	paths, _ := spec["paths"].(map[string]any)
	for path, operations := range additionalPaths {
		existing, exists := paths[path].(map[string]any)
		if !exists {
			paths[path] = operations
			continue
		}
		for method, operation := range operations {
			if _, hasMethod := existing[method]; !hasMethod {
				existing[method] = operation
			}
		}
	}
	return spec
}
