package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func bootstrapTestCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.GenerateCA(2048)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	certPEM, keyPEM, err := ca.IssueServerCert(2048, "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("server pair: %v", err)
	}
	ca.ServerCert = pair
	ca.ServerCertPEM = certPEM
	ca.ServerKeyPEM = keyPEM
	return ca
}

func TestBootstrapPlanHTTPSDomainMaster(t *testing.T) {
	ca := bootstrapTestCA(t)
	plan, err := planBootstrapEnroll("https://panel.example.com:2053", 2083, ca, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.masterURL != "https://panel.example.com:2053" || plan.viaControl || plan.caPin != "" {
		t.Fatalf("unexpected https plan: %+v", plan)
	}
	if !strings.Contains(plan.caPEM, "BEGIN CERTIFICATE") {
		t.Fatal("https plan must embed internal CA for merged-pool enroll")
	}
	script := renderAgentBootstrapScriptWithPlan(models.NodeRoleMix, plan, "tok-https", "v1.0.0")
	for _, want := range []string{
		"MASTER_URL='https://panel.example.com:2053'",
		"DATA_DIR='/var/lib/mixgate/node_mix'",
		"LEGACY_DATA_DIR='/etc/mixgate/node_mix'",
		`curl -fsSL --max-time 5 "${MASTER_URL}/api/version" >/dev/null 2>&1 || curl -fsSL --cacert`,
		"--ca-cert",
		"BEGIN CERTIFICATE",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("https bootstrap script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "--ca-pin") {
		t.Fatalf("public https bootstrap must not pin the internal CA:\n%s", script)
	}
	assertEnrollBeforeInstall(t, script)
}

func TestBootstrapPlanHTTPIPMasterUsesControlPortAndPin(t *testing.T) {
	ca := bootstrapTestCA(t)
	plan, err := planBootstrapEnroll("http://203.0.113.10:2053", 2083, ca, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.masterURL != "https://203.0.113.10:2083" || !plan.viaControl {
		t.Fatalf("unexpected http plan: %+v", plan)
	}
	if plan.caPin != pki.CertFingerprint(ca.Cert) {
		t.Fatalf("plan pin must be the master CA fingerprint, got %q", plan.caPin)
	}
	script := renderAgentBootstrapScriptWithPlan(models.NodeRoleMix, plan, "tok-http", "v1.0.0")
	for _, want := range []string{
		"MASTER_URL='https://203.0.113.10:2083'",
		"CA_PIN='" + plan.caPin + "'",
		"--ca-pin",
		"--ca-cert",
		`curl -fsSL --cacert "${TMP_DIR}/master-ca.crt" --max-time 5 "${MASTER_URL}/api/version"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("http bootstrap script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "http://203.0.113.10:2053") {
		t.Fatalf("bootstrap must not target plain-http panel port:\n%s", script)
	}
	assertEnrollBeforeInstall(t, script)
}

func TestBootstrapPlanLoopbackAndRejections(t *testing.T) {
	ca := bootstrapTestCA(t)
	plan, err := planBootstrapEnroll("http://127.0.0.1:2053", 2083, ca, nil)
	if err != nil {
		t.Fatalf("loopback plan: %v", err)
	}
	if plan.masterURL != "http://127.0.0.1:2053" || plan.caPEM != "" || plan.caPin != "" {
		t.Fatalf("unexpected loopback plan: %+v", plan)
	}
	if _, err := planBootstrapEnroll("http://203.0.113.10:2053", 2083, nil, nil); err == nil {
		t.Fatal("http master without CA must be rejected instead of generating an unusable bootstrap")
	}
	if _, err := planBootstrapEnroll("http://203.0.113.10:2053", 0, ca, nil); err == nil {
		t.Fatal("http master without control port must be rejected")
	}
}

func assertEnrollBeforeInstall(t *testing.T, script string) {
	t.Helper()
	enrollIdx := strings.Index(script, `"${TMP_DIR}/${BIN_NAME}-bin" enroll`)
	installIdx := strings.Index(script, `install -m 0755 "${TMP_DIR}/${BIN_NAME}-bin" "${INSTALL_DIR}/${BIN_NAME}-bin"`)
	menuIdx := strings.Index(script, `install -m 0755 "${TMP_DIR}/${MENU_SCRIPT}" "${INSTALL_DIR}/${BIN_NAME}"`)
	if enrollIdx < 0 || installIdx < 0 || menuIdx < 0 {
		t.Fatalf("script missing staged enroll/install steps:\n%s", script)
	}
	if enrollIdx > installIdx || enrollIdx > menuIdx {
		t.Fatalf("enroll must succeed before binary/menu install:\n%s", script)
	}
	for _, want := range []string{
		"no binary, menu script, or service was installed",
		`[[ ! -s "${DATA_DIR}/agent.json" ]]`,
		"tokens are single-use",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing atomicity/recovery marker %q:\n%s", want, script)
		}
	}
}

func TestEnrollHandlerMountsControlPlaneRoutes(t *testing.T) {
	srv := &Server{}
	handler := srv.EnrollHandler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/version", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/version on enroll handler: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/enroll", strings.NewReader(`{}`))
	req.RemoteAddr = "203.0.113.10:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/enroll without CA must reach enroll handler and fail closed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestControlPinnedPubkeyFormat(t *testing.T) {
	ca := bootstrapTestCA(t)
	srv := &Server{ca: ca}
	pin := srv.ControlPinnedPubkey()
	if !strings.HasPrefix(pin, "sha256//") || len(pin) < len("sha256//")+40 {
		t.Fatalf("unexpected pinned pubkey %q", pin)
	}
}

func TestBootstrapPlanSelfSignedPanelLeafPin(t *testing.T) {
	ca := bootstrapTestCA(t)
	plan, err := planBootstrapEnroll("https://203.0.113.10:2053", 2083, ca, ca.Cert)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.caPin != pki.CertFingerprint(ca.Cert) || !strings.HasPrefix(plan.curlPin, "sha256//") {
		t.Fatalf("self-signed panel leaf must be pinned: %+v", plan)
	}
	script := renderAgentBootstrapScriptWithPlan(models.NodeRoleMix, plan, "tok-pin", "v1.0.0")
	for _, want := range []string{"--ca-pin", "--pinnedpubkey"} {
		if !strings.Contains(script, want) {
			t.Fatalf("self-signed bootstrap script missing %q:\n%s", want, script)
		}
	}
	assertEnrollBeforeInstall(t, script)
}
