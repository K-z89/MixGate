package publicapi

import "testing"

func TestSweepOpenAPIInScopePaths(t *testing.T) {
	spec := BuildOpenAPISpec()
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatal("paths missing")
	}
	for _, path := range []string{
		"/api/admins",
		"/api/auth/password",
		"/api/bot/install",
		"/api/clients/{id}",
		"/api/federation/clients/{id}/export",
		"/api/hosts/reorder",
		"/api/inbounds/keygen",
		"/api/outbounds/{id}/test",
		"/api/settings/backup/passphrase",
		"/api/vpn-providers/{provider}/catalog",
		"/api/webhooks/{id}/test",
	} {
		if _, ok := paths[path]; !ok {
			t.Fatalf("OpenAPI path missing: %s", path)
		}
	}
}
