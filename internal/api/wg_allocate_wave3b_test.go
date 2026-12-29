package api

import (
	"encoding/json"
	"sync"
	"testing"

	"mixgate/internal/models"
	"mixgate/internal/nodeagent/wg"
)

func TestAllocateNextIPConcurrentUniqueness(t *testing.T) {
	const workers = 64
	results := make([]string, workers)
	var wgGroup sync.WaitGroup
	for i := 0; i < workers; i++ {
		wgGroup.Add(1)
		go func(idx int) {
			defer wgGroup.Done()
			results[idx] = allocateNextIP("10.201.7.1/24", map[string]bool{})
		}(i)
	}
	wgGroup.Wait()
	seen := make(map[string]bool, workers)
	for _, ip := range results {
		if ip == "" {
			t.Fatalf("expected an allocated ip for every concurrent caller, got %v", results)
		}
		if seen[ip] {
			t.Fatalf("duplicate ip allocated concurrently: %s in %v", ip, results)
		}
		seen[ip] = true
	}
}

func TestAllocateNextIPNormalizationAndExhaustion(t *testing.T) {
	used := map[string]bool{
		"10.202.7.2":    true,
		"10.202.7.3/32": true,
	}
	if ip := allocateNextIP("10.202.7.1/24", used); ip != "10.202.7.4/32" {
		t.Fatalf("expected bare and cidr used ips to be honored, got %s", ip)
	}
	if ip := allocateNextIP("10.203.7.1/30", map[string]bool{}); ip != "10.203.7.2/32" {
		t.Fatalf("expected only host ip in /30, got %s", ip)
	}
	if ip := allocateNextIP("10.203.7.1/30", map[string]bool{"10.203.7.2/32": true}); ip != "" {
		t.Fatalf("expected exhaustion to return empty instead of a duplicate, got %s", ip)
	}
	if ip := allocateNextIP("not-a-cidr", map[string]bool{}); ip != "" {
		t.Fatalf("expected invalid cidr to return empty, got %s", ip)
	}
	if ip := allocateNextIP("fd66::1/64", map[string]bool{}); ip != "" {
		t.Fatalf("expected ipv6 cidr to return empty, got %s", ip)
	}
}

func TestGenerateWireGuardConfigCorruptExistingClientSurfaces(t *testing.T) {
	settings, _ := json.Marshal(wg.InboundSettings{AddressCIDR: "10.204.7.1/24"})
	inb := &models.Inbound{Protocol: "wireguard", SettingsJSON: string(settings)}
	existing := []models.Client{{ID: 9, ConfigJSON: `{"assigned_ip":`}}
	if _, err := generateClientConfigJSON(inb, "bob", 1, existing); err == nil {
		t.Fatalf("expected corrupt existing client config to surface instead of risking ip reuse")
	}
}

func TestGenerateWireGuardConfigConcurrentUniqueness(t *testing.T) {
	settings, _ := json.Marshal(wg.InboundSettings{AddressCIDR: "10.205.7.1/24"})
	inb := &models.Inbound{Protocol: "wireguard", SettingsJSON: string(settings)}
	const workers = 32
	results := make([]string, workers)
	errs := make([]error, workers)
	var wgGroup sync.WaitGroup
	for i := 0; i < workers; i++ {
		wgGroup.Add(1)
		go func(idx int) {
			defer wgGroup.Done()
			raw, err := generateClientConfigJSON(inb, "bob", 1, nil)
			errs[idx] = err
			if err == nil {
				var cfg wg.ClientConfig
				if jsonErr := json.Unmarshal([]byte(raw), &cfg); jsonErr == nil {
					results[idx] = cfg.AssignedIP
				}
			}
		}(i)
	}
	wgGroup.Wait()
	seen := make(map[string]bool, workers)
	for i, ip := range results {
		if errs[i] != nil {
			t.Fatalf("generate %d: %v", i, errs[i])
		}
		if ip == "" || seen[ip] {
			t.Fatalf("duplicate or empty ip at %d: %q in %v", i, ip, results)
		}
		seen[ip] = true
	}
}
