package api

import (
	"encoding/json"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func TestSweepGenerateClientConfigValidation(t *testing.T) {
	if _, err := generateClientConfigJSON(&models.Inbound{Protocol: "unknown"}, "user", 1, nil); err == nil {
		t.Fatal("expected unknown protocol to be rejected")
	}
	out, err := generateClientConfigJSON(&models.Inbound{Protocol: "openvpn"}, "!!!", 1, []models.Client{{ConfigJSON: `{"username":"config","password":"x"}`}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Username == "" || cfg.Username == "config" || !strings.HasPrefix(cfg.Username, "user-") {
		t.Fatalf("unexpected fallback username %q", cfg.Username)
	}
}
