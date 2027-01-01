package botlauncher

import "testing"

func TestSweepValidateInstallConfigStrict(t *testing.T) {
	cfg := InstallConfig{
		BotToken:   "123456:abcdefghijklmnopqrstuvwxyz",
		AdminIDs:   "123456789",
		MixGateURL: "http://127.0.0.1:8080",
		BotLang:    "en",
	}
	if _, err := ValidateInstallConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	cfg.BotToken = "prefix 123456:abcdefghijklmnopqrstuvwxyz suffix"
	if _, err := ValidateInstallConfig(cfg, true); err == nil {
		t.Fatal("expected embedded token rejection")
	}
	cfg.BotToken = "123456:abcdefghijklmnopqrstuvwxyz"
	cfg.MixGateURL = "https://user:pass@example.com"
	if _, err := ValidateInstallConfig(cfg, true); err == nil {
		t.Fatal("expected URL userinfo rejection")
	}
	cfg.MixGateURL = "http://127.0.0.1:8080"
	cfg.MixGateCertFingerprint = "not-a-fingerprint"
	if _, err := ValidateInstallConfig(cfg, true); err == nil {
		t.Fatal("expected fingerprint rejection")
	}
}
