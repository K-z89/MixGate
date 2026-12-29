package mixgatefed

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTLSModeSkipDisallowedAndPinValidated(t *testing.T) {
	if _, err := BuildTLSConfig("skip", ""); err == nil {
		t.Fatalf("tls_mode skip must be disallowed")
	}
	if _, err := BuildTLSConfig("pin", ""); err == nil {
		t.Fatalf("tls_mode pin without fingerprint must fail")
	}
	if _, err := BuildTLSConfig("pin", strings.Repeat("zz", 32)); err == nil {
		t.Fatalf("tls_mode pin with non-hex fingerprint must fail")
	}
	cfg, err := BuildTLSConfig("verify", "")
	if err != nil {
		t.Fatalf("verify mode: %v", err)
	}
	if cfg.InsecureSkipVerify {
		t.Fatalf("verify mode must not skip verification")
	}
}

func TestTLSPinMatchesOnlyExactCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	leaf := server.Certificate()
	sum := sha256.Sum256(leaf.Raw)
	pin := hex.EncodeToString(sum[:])

	cfg, err := BuildTLSConfig("pin", pin)
	if err != nil {
		t.Fatalf("pin config: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("pinned request should succeed: %v", err)
	}
	_ = resp.Body.Close()

	wrong := strings.Repeat("00", 32)
	cfg, err = BuildTLSConfig("pin", wrong)
	if err != nil {
		t.Fatalf("wrong pin config: %v", err)
	}
	client = &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	if _, err := client.Get(server.URL); err == nil {
		t.Fatalf("mismatched pin must be rejected")
	}

	verifyCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	client = &http.Client{Transport: &http.Transport{TLSClientConfig: verifyCfg}}
	if _, err := client.Get(server.URL); err == nil {
		t.Fatalf("self-signed certificate must fail standard verification")
	}
}
