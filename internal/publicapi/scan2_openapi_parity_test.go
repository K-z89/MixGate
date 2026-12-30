package publicapi

import (
	"sort"
	"testing"
)

func TestScan2OpenAPIParityWithPanelRoutes(t *testing.T) {
	spec := BuildOpenAPISpec()
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatal("paths missing")
	}
	expected := map[string][]string{
		"/api/admins":                                      {"get", "post"},
		"/api/admins/{id}":                                 {"delete", "put"},
		"/api/admins/{id}/password":                        {"post"},
		"/api/api-keys":                                    {"get", "post"},
		"/api/api-keys/{id}":                               {"delete", "patch", "put"},
		"/api/audit-logs":                                  {"get"},
		"/api/auth/login":                                  {"post"},
		"/api/auth/logout":                                 {"post"},
		"/api/auth/me":                                     {"get"},
		"/api/auth/password":                               {"post"},
		"/api/auth/totp/disable":                           {"post"},
		"/api/auth/totp/enable":                            {"post"},
		"/api/auth/totp/setup":                             {"post"},
		"/api/autoconfig/analyze":                          {"post"},
		"/api/autoconfig/apply":                            {"post"},
		"/api/bootstrap/mixel/{token}":                     {"get"},
		"/api/bootstrap/node/{token}":                      {"get"},
		"/api/bot/action":                                  {"post"},
		"/api/bot/config":                                  {"put"},
		"/api/bot/install":                                 {"post"},
		"/api/bot/logs":                                    {"get"},
		"/api/bot/status":                                  {"get"},
		"/api/client-groups":                               {"get", "post"},
		"/api/client-groups/{id}":                          {"delete", "patch", "put"},
		"/api/clients":                                     {"get", "post"},
		"/api/clients/bulk":                                {"post"},
		"/api/clients/bulk-create":                         {"post"},
		"/api/clients/{id}":                                {"delete", "get", "patch", "put"},
		"/api/clients/{id}/export":                         {"get"},
		"/api/clients/{id}/reset-traffic":                  {"post"},
		"/api/clients/{id}/toggle":                         {"post"},
		"/api/dashboard/info":                              {"get"},
		"/api/dashboard/stats":                             {"get"},
		"/api/enroll":                                      {"post"},
		"/api/federation-keys":                             {"get", "post"},
		"/api/federation-keys/{id}":                        {"delete", "patch"},
		"/api/federation/clients":                          {"get", "post"},
		"/api/federation/clients/{id}":                     {"delete", "patch"},
		"/api/federation/clients/{id}/export":              {"get"},
		"/api/federation/clients/{id}/reset-traffic":       {"post"},
		"/api/federation/clients/{id}/toggle":              {"post"},
		"/api/federation/hosts":                            {"get", "post"},
		"/api/federation/hosts/{id}":                       {"delete", "patch"},
		"/api/federation/inbounds":                         {"get", "post"},
		"/api/federation/inbounds/{id}":                    {"delete", "patch"},
		"/api/federation/inbounds/{id}/toggle":             {"post"},
		"/api/federation/status":                           {"get"},
		"/api/health":                                      {"get"},
		"/api/hosts":                                       {"get", "post"},
		"/api/hosts/reorder":                               {"post"},
		"/api/hosts/{id}":                                  {"delete", "patch", "put"},
		"/api/hosts/{id}/toggle":                           {"post"},
		"/api/inbounds":                                    {"get", "post"},
		"/api/inbounds/bulk":                               {"post"},
		"/api/inbounds/export-links":                       {"get", "post"},
		"/api/inbounds/keygen":                             {"post"},
		"/api/inbounds/probe-reality":                      {"post"},
		"/api/inbounds/{id}":                               {"delete", "patch", "put"},
		"/api/inbounds/{id}/clone":                         {"post"},
		"/api/inbounds/{id}/reset-traffic":                 {"post"},
		"/api/migration/execute":                           {"post"},
		"/api/migration/preview":                           {"post"},
		"/api/node-panels":                                 {"get", "post"},
		"/api/node-panels/test":                            {"post"},
		"/api/node-panels/{id}":                            {"delete", "patch", "put"},
		"/api/node-panels/{id}/clients":                    {"get", "post"},
		"/api/node-panels/{id}/clients/{clientKey}":        {"delete"},
		"/api/node-panels/{id}/clients/{clientKey}/export": {"get"},
		"/api/node-panels/{id}/clients/{clientKey}/reset-traffic": {"post"},
		"/api/node-panels/{id}/clients/{clientKey}/toggle":        {"post"},
		"/api/node-panels/{id}/inbounds":                          {"get", "post"},
		"/api/node-panels/{id}/inbounds/{inboundId}":              {"delete", "patch", "put"},
		"/api/node-panels/{id}/inbounds/{inboundId}/toggle":       {"post"},
		"/api/node-panels/{id}/nodes":                             {"get"},
		"/api/node-panels/{id}/test":                              {"post"},
		"/api/nodes":                                              {"get"},
		"/api/nodes/enroll-token":                                 {"post"},
		"/api/nodes/update-all":                                   {"post"},
		"/api/nodes/xray-version-all":                             {"post"},
		"/api/nodes/{id}":                                         {"delete"},
		"/api/nodes/{id}/engines/install":                         {"post"},
		"/api/nodes/{id}/restart-engine":                          {"post"},
		"/api/nodes/{id}/update":                                  {"post"},
		"/api/nodes/{id}/xray-config":                             {"get"},
		"/api/nodes/{id}/xray-metrics":                            {"get"},
		"/api/nodes/{id}/xray-version":                            {"post"},
		"/api/openapi.json":                                       {"get"},
		"/api/outbounds":                                          {"get", "post"},
		"/api/outbounds/import":                                   {"post"},
		"/api/outbounds/import/preview":                           {"post"},
		"/api/outbounds/parse-uri":                                {"post"},
		"/api/outbounds/tor-bulk":                                 {"post"},
		"/api/outbounds/warp-register":                            {"post"},
		"/api/outbounds/{id}":                                     {"delete", "patch", "put"},
		"/api/outbounds/{id}/test":                                {"post"},
		"/api/routing":                                            {"get", "post"},
		"/api/routing/{id}":                                       {"delete", "patch", "put"},
		"/api/settings":                                           {"get", "put"},
		"/api/settings/backup":                                    {"get"},
		"/api/settings/backup/download":                           {"get"},
		"/api/settings/backup/passphrase":                         {"put"},
		"/api/settings/backup/restore":                            {"post"},
		"/api/settings/geo/update":                                {"post"},
		"/api/settings/nginx/apply":                               {"post"},
		"/api/settings/nginx/disable":                             {"post"},
		"/api/settings/notifications":                             {"get"},
		"/api/settings/notifications/config":                      {"get", "put"},
		"/api/settings/notifications/test-discord":                {"post"},
		"/api/settings/notifications/test-email":                  {"post"},
		"/api/settings/panel-path":                                {"patch"},
		"/api/settings/restart-panel":                             {"post"},
		"/api/settings/ssl":                                       {"get", "put"},
		"/api/settings/ssl-status":                                {"get"},
		"/api/settings/ssl/issue":                                 {"post"},
		"/api/settings/ssl/upload":                                {"post"},
		"/api/settings/sub-template":                              {"delete", "get", "post"},
		"/api/settings/sub-template/preview":                      {"get", "post"},
		"/api/settings/sub-template/starter":                      {"get"},
		"/api/settings/telegram":                                  {"get", "put"},
		"/api/settings/telegram/backup-now":                       {"post"},
		"/api/settings/telegram/send-backup":                      {"post"},
		"/api/settings/telegram/test-report":                      {"post"},
		"/api/system/artifact-cache":                              {"delete", "get"},
		"/api/settings/database/reset":                            {"post"},
		"/api/system/panel-version":                               {"post"},
		"/api/system/panel-version/status":                        {"get"},
		"/api/system/releases":                                    {"get"},
		"/api/tunnels":                                            {"get", "post"},
		"/api/tunnels/{id}":                                       {"delete", "patch", "put"},
		"/api/tunnels/{id}/test":                                  {"post"},
		"/api/tunnels/{id}/toggle":                                {"post"},
		"/api/v1/admins":                                          {"get", "post"},
		"/api/v1/admins/{id}":                                     {"patch"},
		"/api/v1/clients":                                         {"get", "post"},
		"/api/v1/clients/by-name/{name}":                          {"get"},
		"/api/v1/clients/{id}":                                    {"delete", "get", "patch"},
		"/api/v1/clients/{id}/renew":                              {"post"},
		"/api/v1/clients/{id}/reset-traffic":                      {"post"},
		"/api/v1/clients/{id}/toggle":                             {"post"},
		"/api/v1/clients/{id}/{action}":                           {"get"},
		"/api/v1/groups":                                          {"get"},
		"/api/v1/inbounds":                                        {"get"},
		"/api/v1/info":                                            {"get"},
		"/api/v1/nodes":                                           {"get"},
		"/api/v1/tunnels":                                         {"get"},
		"/api/version":                                            {"get"},
		"/api/vpn-providers":                                      {"get"},
		"/api/vpn-providers/accounts":                             {"post"},
		"/api/vpn-providers/accounts/{id}":                        {"delete"},
		"/api/vpn-providers/{provider}/catalog":                   {"post"},
		"/api/vpn-providers/{provider}/outbounds":                 {"post"},
		"/api/webhooks":                                           {"get", "post"},
		"/api/webhooks/{id}":                                      {"delete", "patch", "put"},
		"/api/webhooks/{id}/test":                                 {"post"},
	}
	for path, methods := range expected {
		rawOps, ok := paths[path]
		if !ok {
			t.Errorf("OpenAPI path missing: %s", path)
			continue
		}
		ops, ok := rawOps.(map[string]any)
		if !ok {
			t.Errorf("OpenAPI path %s has unexpected shape %T", path, rawOps)
			continue
		}
		for _, method := range methods {
			if _, ok := ops[method]; !ok {
				t.Errorf("OpenAPI operation missing: %s %s", method, path)
			}
		}
	}
	allowedExtra := map[string]bool{
		"/api/v1/clients/{id}/export": true,
	}
	extra := make([]string, 0)
	for path := range paths {
		if _, ok := expected[path]; !ok && !allowedExtra[path] {
			extra = append(extra, path)
		}
	}
	sort.Strings(extra)
	for _, path := range extra {
		t.Errorf("OpenAPI documents unknown route: %s", path)
	}
}
