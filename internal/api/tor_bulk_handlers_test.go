package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/torexit"
)

type torBulkResponse struct {
	Created       []models.Outbound `json:"created"`
	Results       []torBulkResult   `json:"results"`
	Skipped       []torBulkResult   `json:"skipped"`
	Errors        []torBulkResult   `json:"errors"`
	Count         int               `json:"count"`
	CreatedN      int               `json:"created_count"`
	SkippedN      int               `json:"skipped_count"`
	ErrorN        int               `json:"error_count"`
	SyncCoalesced bool              `json:"sync_coalesced"`
	TorCapacity   *struct {
		MaxRunningInstances int    `json:"max_running_instances"`
		Env                 string `json:"env"`
		Note                string `json:"note"`
	} `json:"tor_capacity"`
}

func torBulkSetup(t *testing.T) (http.Handler, string, []*http.Cookie, string, int64, interface {
	ListOutbounds(context.Context, int64, string) ([]models.Outbound, error)
	CreateOutbound(context.Context, *models.Outbound) (*models.Outbound, error)
}) {
	t.Helper()
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-tor-bulk",
		Name:            "tor-bulk-node",
		Host:            "198.51.100.31",
		AgentVersion:    "1.1.0",
		CertFingerprint: "fp-tor-bulk",
		Status:          "online",
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler, superPath, cookies, csrf, nodeID, store
}

func torBulkPost(t *testing.T, handler http.Handler, superPath string, cookies []*http.Cookie, csrf string, payload map[string]any) (*httptest.ResponseRecorder, torBulkResponse) {
	t.Helper()
	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds/tor-bulk", cookies, csrf, payload)
	var resp torBulkResponse
	if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode tor bulk response: %v body=%s", err, rec.Body.String())
		}
	}
	return rec, resp
}

func TestTorBulkCreatesAllCountriesWithDistinctPorts(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, store := torBulkSetup(t)
	countries := []string{"DE", "NL", "JP", "US", "GB", "FR", "SE", "CH"}
	rec, resp := torBulkPost(t, handler, superPath, cookies, csrf, map[string]any{
		"node_id":        nodeID,
		"tag_prefix":     "tor",
		"exit_countries": countries,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("bulk create: %d %s", rec.Code, rec.Body.String())
	}
	if resp.Count != len(countries) || resp.CreatedN != len(countries) || len(resp.Created) != len(countries) || len(resp.Results) != len(countries) {
		t.Fatalf("expected %d created, got %+v", len(countries), resp)
	}
	if resp.SkippedN != 0 || resp.ErrorN != 0 {
		t.Fatalf("expected no skips/errors, got skipped=%v errors=%v", resp.Skipped, resp.Errors)
	}
	ports := make(map[int]string)
	tags := make(map[string]bool)
	for i, result := range resp.Results {
		if result.Status != "created" || result.ExitCountry != countries[i] || result.OutboundID <= 0 || result.SocksPort < 1024 {
			t.Fatalf("bad result %d: %+v", i, result)
		}
		if prior, dup := ports[result.SocksPort]; dup {
			t.Fatalf("port %d reused for %s and %s", result.SocksPort, prior, result.ExitCountry)
		}
		ports[result.SocksPort] = result.ExitCountry
		if tags[result.Tag] {
			t.Fatalf("tag %q reused", result.Tag)
		}
		tags[result.Tag] = true
	}
	stored, err := store.ListOutbounds(context.Background(), nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != len(countries) {
		t.Fatalf("stored tor outbounds = %d, want %d", len(stored), len(countries))
	}
	storedPorts := make(map[int]bool)
	storedCountries := make(map[string]bool)
	for _, outbound := range stored {
		var cfg TorOutboundSettings
		if err := json.Unmarshal([]byte(outbound.SettingsJSON), &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Provider != "tor" || cfg.ExitCountry == "" || cfg.SocksPort < 1024 {
			t.Fatalf("bad stored tor settings: %+v", cfg)
		}
		if storedPorts[cfg.SocksPort] {
			t.Fatalf("stored port %d reused", cfg.SocksPort)
		}
		storedPorts[cfg.SocksPort] = true
		storedCountries[cfg.ExitCountry] = true
	}
	for _, code := range countries {
		if !storedCountries[code] {
			t.Fatalf("country %s not stored", code)
		}
	}
}

func TestTorBulkPartialFailureDoesNotAbortRest(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, store := torBulkSetup(t)
	rec, resp := torBulkPost(t, handler, superPath, cookies, csrf, map[string]any{
		"node_id":        nodeID,
		"exit_countries": []string{"DE", "XX", "NL", "NLD", "JP"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("partial bulk create: %d %s", rec.Code, rec.Body.String())
	}
	if resp.CreatedN != 3 || resp.ErrorN != 2 || len(resp.Results) != 5 {
		t.Fatalf("expected 3 created / 2 errors / 5 results, got %+v", resp)
	}
	wantStatuses := []string{"created", "error", "created", "error", "created"}
	for i, want := range wantStatuses {
		if resp.Results[i].Status != want {
			t.Fatalf("result %d status = %q, want %q (%+v)", i, resp.Results[i].Status, want, resp.Results[i])
		}
	}
	stored, err := store.ListOutbounds(context.Background(), nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 {
		t.Fatalf("stored tor outbounds = %d, want 3", len(stored))
	}
}

func TestTorBulkDuplicatesAndExistingAreSkipped(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, store := torBulkSetup(t)
	if _, err := store.CreateOutbound(context.Background(), &models.Outbound{
		NodeID:       nodeID,
		Tag:          "my-tor-de",
		Protocol:     "tor",
		SettingsJSON: `{"provider":"tor","exitCountry":"DE","socksPort":19050}`,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}
	rec, resp := torBulkPost(t, handler, superPath, cookies, csrf, map[string]any{
		"node_id":        nodeID,
		"exit_countries": []string{"de", "NL", "nl", "JP"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("duplicate bulk create: %d %s", rec.Code, rec.Body.String())
	}
	if resp.CreatedN != 2 || resp.SkippedN != 2 || resp.ErrorN != 0 {
		t.Fatalf("expected 2 created / 2 skipped, got %+v", resp)
	}
	if resp.Results[0].Status != "skipped" || resp.Results[0].Error != "already_exists" || resp.Results[0].Tag != "my-tor-de" || resp.Results[0].SocksPort != 19050 {
		t.Fatalf("existing DE must be reported as skipped: %+v", resp.Results[0])
	}
	if resp.Results[2].Status != "skipped" || resp.Results[2].Error != "duplicate_in_request" {
		t.Fatalf("repeated NL must be reported as skipped: %+v", resp.Results[2])
	}
	for _, result := range resp.Results {
		if result.Status == "created" && result.SocksPort == 19050 {
			t.Fatalf("allocated port collides with existing tor outbound: %+v", result)
		}
	}
	rec, resp = torBulkPost(t, handler, superPath, cookies, csrf, map[string]any{
		"node_id":        nodeID,
		"exit_countries": []string{"DE", "NL", "JP"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("idempotent re-run: %d %s", rec.Code, rec.Body.String())
	}
	if resp.CreatedN != 0 || resp.SkippedN != 3 || resp.ErrorN != 0 {
		t.Fatalf("re-run must skip all existing, got %+v", resp)
	}
	stored, err := store.ListOutbounds(context.Background(), nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 {
		t.Fatalf("stored tor outbounds = %d, want 3", len(stored))
	}
}

func TestTorBulkAllCreatesEveryCountry(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, store := torBulkSetup(t)
	started := time.Now()
	rec, resp := torBulkPost(t, handler, superPath, cookies, csrf, map[string]any{
		"node_id": nodeID,
		"all":     true,
	})
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("bulk all took %s; panel creation must stay fast and DB-only", elapsed)
	}
	if !resp.SyncCoalesced || resp.TorCapacity == nil || resp.TorCapacity.MaxRunningInstances <= 0 || resp.TorCapacity.Env != "MIXGATE_TOR_MAX_INSTANCES" || resp.TorCapacity.Note == "" {
		t.Fatalf("bulk all must report coalesced sync and tor capacity guidance: %+v", resp.TorCapacity)
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("bulk all: %d %s", rec.Code, rec.Body.String())
	}
	want := len(torexit.Codes())
	if resp.CreatedN != want || resp.SkippedN != 0 || resp.ErrorN != 0 {
		t.Fatalf("bulk all created=%d skipped=%d errors=%d, want %d created", resp.CreatedN, resp.SkippedN, resp.ErrorN, want)
	}
	ports := make(map[int]bool, want)
	for _, result := range resp.Results {
		if ports[result.SocksPort] {
			t.Fatalf("port %d reused in bulk all", result.SocksPort)
		}
		ports[result.SocksPort] = true
	}
	stored, err := store.ListOutbounds(context.Background(), nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != want {
		t.Fatalf("stored tor outbounds = %d, want %d", len(stored), want)
	}
}

func TestTorBulkValidation(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, _ := torBulkSetup(t)
	tooMany := make([]string, 0, torBulkMaxCountries+1)
	for i := 0; i <= torBulkMaxCountries; i++ {
		tooMany = append(tooMany, "DE")
	}
	for name, payload := range map[string]map[string]any{
		"empty":      {"node_id": nodeID, "exit_countries": []string{}},
		"missing":    {"node_id": nodeID},
		"too many":   {"node_id": nodeID, "exit_countries": tooMany},
		"bad prefix": {"node_id": nodeID, "tag_prefix": "bad prefix", "exit_countries": []string{"DE"}},
	} {
		rec, _ := torBulkPost(t, handler, superPath, cookies, csrf, payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s, want 400", name, rec.Code, rec.Body.String())
		}
	}
}

func TestTorBulkConcurrentRequestsDoNotDuplicateOrCrash(t *testing.T) {
	handler, superPath, cookies, csrf, nodeID, store := torBulkSetup(t)
	payload := map[string]any{"node_id": nodeID, "all": true}
	codes := make([]int, 4)
	created := make([]int, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds/tor-bulk", cookies, csrf, payload)
			codes[i] = rec.Code
			if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
				var resp torBulkResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err == nil {
					created[i] = resp.CreatedN
				}
			}
		}(i)
	}
	wg.Wait()
	totalCreated := 0
	for i, code := range codes {
		if code != http.StatusOK && code != http.StatusCreated && code != http.StatusConflict {
			t.Fatalf("concurrent bulk %d status = %d, want 200/201/409", i, code)
		}
		totalCreated += created[i]
	}
	want := len(torexit.Codes())
	if totalCreated != want {
		t.Fatalf("concurrent bulk created total = %d, want %d exactly once", totalCreated, want)
	}
	stored, err := store.ListOutbounds(context.Background(), nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != want {
		t.Fatalf("stored tor outbounds = %d, want %d without duplicates", len(stored), want)
	}
	rec, resp := torBulkPost(t, handler, superPath, cookies, csrf, payload)
	if rec.Code != http.StatusOK || resp.CreatedN != 0 || resp.SkippedN != want {
		t.Fatalf("idempotent re-run after concurrency: %d %+v", rec.Code, resp)
	}
}
