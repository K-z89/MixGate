package agenthub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func mtlsTestClient(t *testing.T, ca *pki.CA, certPEM []byte, keyPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatalf("append CA PEM")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: "127.0.0.1",
	}
	if len(certPEM) > 0 {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("client keypair: %v", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg},
		Timeout:   5 * time.Second,
	}
}

func TestAgentHubMTLSEnforcement(t *testing.T) {
	store, ca, hub := setupHubTestEnv(t)
	ctx := context.Background()

	if ca.ServerTLSConfig().ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("hub TLS must require and verify client certificates")
	}

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("pending", 2048)
	if err != nil {
		t.Fatalf("generate CSR: %v", err)
	}
	nodeUUID := "uuid-mtls-enforce-1"
	certPEM, fingerprint, err := ca.SignAgentCSR(csrPEM, nodeUUID, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign CSR: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	parsedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse agent cert: %v", err)
	}
	if got := pki.NodeUUIDFromCert(parsedCert); got != nodeUUID {
		t.Fatalf("cert SAN/CN identity = %q, want %q", got, nodeUUID)
	}
	if len(parsedCert.URIs) == 0 {
		t.Fatalf("new agent cert must carry URI SAN node identity")
	}
	if err := pki.ValidateAgentCertBinding(parsedCert, "uuid-other-node"); err == nil {
		t.Fatalf("cert binding must reject mismatched node identity")
	}

	if _, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "mtls-node-1",
		Host:            "127.0.0.1",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: fingerprint,
		Status:          "offline",
	}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = ca.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	noCertClient := mtlsTestClient(t, ca, nil, nil)
	if resp, err := noCertClient.Get(srv.URL + "/agent/version"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("connection without client certificate must fail mTLS handshake, got status %d", resp.StatusCode)
	}

	validClient := mtlsTestClient(t, ca, certPEM, keyPEM)
	resp, err := validClient.Get(srv.URL + "/agent/version")
	if err != nil {
		t.Fatalf("valid mTLS request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid mTLS request expected 200, got %d", resp.StatusCode)
	}

	unknownKeyPEM, unknownCSRPEM, err := pki.GenerateClientKeyAndCSR("pending", 2048)
	if err != nil {
		t.Fatalf("generate unknown CSR: %v", err)
	}
	unknownCertPEM, _, err := ca.SignAgentCSR(unknownCSRPEM, "uuid-unknown-node", 24*time.Hour)
	if err != nil {
		t.Fatalf("sign unknown CSR: %v", err)
	}
	unknownClient := mtlsTestClient(t, ca, unknownCertPEM, unknownKeyPEM)
	resp, err = unknownClient.Get(srv.URL + "/agent/version")
	if err != nil {
		t.Fatalf("unknown node request errored instead of 403: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown/revoked node expected 403, got %d", resp.StatusCode)
	}

	revokedKeyPEM, revokedCSRPEM, err := pki.GenerateClientKeyAndCSR("pending", 2048)
	if err != nil {
		t.Fatalf("generate revoked CSR: %v", err)
	}
	revokedUUID := "uuid-mtls-revoked-1"
	revokedCertPEM, _, err := ca.SignAgentCSR(revokedCSRPEM, revokedUUID, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign revoked CSR: %v", err)
	}
	if _, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        revokedUUID,
		Name:            "mtls-node-revoked",
		Host:            "127.0.0.1",
		NodeRole:        models.NodeRoleMix,
		CertFingerprint: "0000000000000000000000000000000000000000000000000000000000000000",
		Status:          "offline",
	}); err != nil {
		t.Fatalf("create revoked node: %v", err)
	}
	revokedClient := mtlsTestClient(t, ca, revokedCertPEM, revokedKeyPEM)
	resp, err = revokedClient.Get(srv.URL + "/agent/version")
	if err != nil {
		t.Fatalf("revoked node request errored instead of 403: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("fingerprint-mismatched node expected 403, got %d", resp.StatusCode)
	}
}
