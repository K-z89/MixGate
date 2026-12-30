package agenthub

import (
	"context"
	"strings"
	"testing"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func TestTunnelCertUsable(t *testing.T) {
	cPEM, kPEM, fp, err := pki.GenerateSelfSignedTunnelCert("example.com")
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	if !tunnelCertUsable(cPEM, kPEM, fp) {
		t.Fatalf("fresh cert must be usable")
	}
	if tunnelCertUsable(cPEM, kPEM, strings.Repeat("0", 64)) {
		t.Fatalf("fingerprint mismatch must not be usable")
	}
	if tunnelCertUsable("not a pem", kPEM, fp) {
		t.Fatalf("corrupt cert must not be usable")
	}
	if tunnelCertUsable("", "", "") {
		t.Fatalf("empty cert must not be usable")
	}
}

func TestBuildSyncTunnelsNoisePrivateKeyOnlyIran(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "noise-foreign", Name: "de-noise", Host: "198.51.100.60",
		NodeRole: models.NodeRoleMix, AgentVersion: "0.4.0", CertFingerprint: "fp-noise-foreign", Status: "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "noise-iran", Name: "ir-noise", Host: "185.10.20.31",
		NodeRole: models.NodeRoleMixel, AgentVersion: "0.4.0-mixel", CertFingerprint: "fp-noise-iran", Status: "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	if _, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name: "noise-tun", IranNodeID: iranID, ForeignNodeID: foreignID,
		Engine: "rathole", Mode: "noise", Protocol: "tcp",
		ListenPort: 33001, TargetPort: 443, TransportPort: 43001, Enabled: true, Status: "pending",
		Config: models.TunnelConfig{
			CarryTCP: true, NoisePrivateKey: "priv-key-material", NoisePublicKey: "pub-key-material",
			TLSCertPEM: "corrupt", TLSKeyPEM: "corrupt", TLSCertFingerprint: strings.Repeat("a", 64),
		},
	}); err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	iranPayload, err := hub.BuildSyncTunnels(ctx, iranID)
	if err != nil {
		t.Fatalf("build iran sync: %v", err)
	}
	if len(iranPayload.Tunnels) != 1 || iranPayload.Tunnels[0].NoisePrivateKey != "priv-key-material" {
		t.Fatalf("iran payload must carry noise private key: %+v", iranPayload.Tunnels)
	}
	if iranPayload.Tunnels[0].TLSCertPEM == "corrupt" || iranPayload.Tunnels[0].TLSCertFingerprint == strings.Repeat("a", 64) {
		t.Fatalf("corrupt persisted cert must be rotated, got fp %s", iranPayload.Tunnels[0].TLSCertFingerprint)
	}
	foreignPayload, err := hub.BuildSyncTunnels(ctx, foreignID)
	if err != nil {
		t.Fatalf("build foreign sync: %v", err)
	}
	if len(foreignPayload.Tunnels) != 1 {
		t.Fatalf("foreign tunnels = %d", len(foreignPayload.Tunnels))
	}
	if foreignPayload.Tunnels[0].NoisePrivateKey != "" {
		t.Fatalf("foreign payload must not carry noise private key")
	}
	if foreignPayload.Tunnels[0].NoisePublicKey != "pub-key-material" {
		t.Fatalf("foreign payload must carry noise public key")
	}
	if foreignPayload.Tunnels[0].TLSKeyPEM != "" {
		t.Fatalf("foreign payload must not carry tls key")
	}
	if foreignPayload.Tunnels[0].TLSCertFingerprint != iranPayload.Tunnels[0].TLSCertFingerprint {
		t.Fatalf("both roles must agree on rotated fingerprint")
	}
}
