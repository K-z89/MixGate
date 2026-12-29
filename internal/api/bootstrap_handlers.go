package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"mixgate/internal/models"
	"mixgate/internal/pki"
	"mixgate/internal/tlsmgr"
	"mixgate/internal/version"
)

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version.Version,
	})
}

func (s *Server) handleBootstrapNode(w http.ResponseWriter, r *http.Request) {
	s.serveBootstrapScript(w, r, models.NodeRoleMix)
}

func (s *Server) handleBootstrapMixel(w http.ResponseWriter, r *http.Request) {
	s.serveBootstrapScript(w, r, models.NodeRoleMixel)
}

func (s *Server) serveBootstrapScript(w http.ResponseWriter, r *http.Request, expectedRole string) {
	rawToken := strings.TrimSpace(r.PathValue("token"))
	if rawToken == "" || len(rawToken) > 128 {
		writeError(w, http.StatusNotFound, "invalid enrollment token")
		return
	}

	tok, err := s.store.GetValidEnrollmentToken(r.Context(), pki.HashToken(rawToken))
	if err != nil {
		writeError(w, http.StatusNotFound, "enrollment token invalid or expired")
		return
	}
	if tok.TargetType != expectedRole {
		writeError(w, http.StatusNotFound, "enrollment token role mismatch")
		return
	}

	plan, err := s.resolveBootstrapPlan(r)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	script := renderAgentBootstrapScriptWithPlan(expectedRole, plan, rawToken, version.Version)

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

type bootstrapPlan struct {
	masterURL  string
	caPEM      string
	caPin      string
	curlPin    string
	viaControl bool
}

func pinnedPubkeyForCert(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(spki)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

func planBootstrapEnroll(rawMasterURL string, controlPort int, ca *pki.CA, panelLeaf *x509.Certificate) (bootstrapPlan, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawMasterURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return bootstrapPlan{}, errors.New("master enrollment URL is not configured")
	}
	caPEM := ""
	if ca != nil && len(ca.CertPEM) > 0 {
		caPEM = strings.TrimSpace(string(ca.CertPEM))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		plan := bootstrapPlan{masterURL: trimmed, caPEM: caPEM}
		if panelLeaf != nil && tlsmgr.IsSelfSigned(panelLeaf) {
			plan.caPin = pki.CertFingerprint(panelLeaf)
			plan.curlPin = pinnedPubkeyForCert(panelLeaf)
		}
		return plan, nil
	case "http":
		if pki.IsLoopbackHost(u.Hostname()) {
			return bootstrapPlan{masterURL: trimmed}, nil
		}
		if ca == nil || ca.Cert == nil || caPEM == "" {
			return bootstrapPlan{}, errors.New("panel is plain HTTP and master CA is unavailable; enable panel HTTPS or initialize the control plane before generating a bootstrap command")
		}
		if controlPort < 1 || controlPort > 65535 {
			return bootstrapPlan{}, errors.New("panel is plain HTTP and no valid TLS control port is configured; enable panel HTTPS or configure the control port before generating a bootstrap command")
		}
		host := u.Hostname()
		if validated, vErr := validateHostOrIP(host); vErr == nil {
			host = validated
		}
		return bootstrapPlan{
			masterURL:  "https://" + net.JoinHostPort(host, strconv.Itoa(controlPort)),
			caPEM:      caPEM,
			caPin:      pki.CertFingerprint(ca.Cert),
			viaControl: true,
		}, nil
	default:
		return bootstrapPlan{}, errors.New("master enrollment URL must use https")
	}
}

type controlPlaneRequestKey struct{}

func markControlPlaneRequest(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), controlPlaneRequestKey{}, true))
}

func isControlPlaneRequest(r *http.Request) bool {
	marked, _ := r.Context().Value(controlPlaneRequestKey{}).(bool)
	return marked
}

func (s *Server) resolveBootstrapPlan(r *http.Request) (bootstrapPlan, error) {
	if isControlPlaneRequest(r) {
		if s.ca == nil || s.ca.Cert == nil || len(s.ca.CertPEM) == 0 {
			return bootstrapPlan{}, errors.New("master CA is unavailable; initialize the control plane before generating a bootstrap command")
		}
		hostPort, err := validateNodeHostPort(r.Host)
		if err != nil {
			return bootstrapPlan{}, errors.New("control plane host is not configured")
		}
		return bootstrapPlan{
			masterURL:  "https://" + hostPort,
			caPEM:      strings.TrimSpace(string(s.ca.CertPEM)),
			caPin:      pki.CertFingerprint(s.ca.Cert),
			viaControl: true,
		}, nil
	}
	controlPort := 0
	if s.cfg != nil {
		controlPort = s.cfg.ControlPort
	}
	var panelLeaf *x509.Certificate
	if s.tlsMgr != nil {
		panelLeaf, _ = s.tlsMgr.PanelLeaf(r.Context())
	}
	return planBootstrapEnroll(s.resolveMasterEnrollURL(r), controlPort, s.ca, panelLeaf)
}

func (s *Server) BootstrapBaseURL(r *http.Request) (string, error) {
	plan, err := s.resolveBootstrapPlan(r)
	if err != nil {
		return "", err
	}
	return plan.masterURL, nil
}

func (s *Server) BootstrapViaControl(r *http.Request) (bool, error) {
	plan, err := s.resolveBootstrapPlan(r)
	if err != nil {
		return false, err
	}
	return plan.viaControl, nil
}

func (s *Server) ControlPinnedPubkey() string {
	if s.ca == nil || len(s.ca.ServerCert.Certificate) == 0 {
		return ""
	}
	leaf := s.ca.ServerCert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(s.ca.ServerCert.Certificate[0])
		if err != nil {
			return ""
		}
		leaf = parsed
	}
	return pinnedPubkeyForCert(leaf)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func renderAgentBootstrapScript(role, masterURL, token, ver, caPEM string) string {
	return renderAgentBootstrapScriptWithPlan(role, bootstrapPlan{masterURL: masterURL, caPEM: caPEM}, token, ver)
}

func renderAgentBootstrapScriptWithPlan(role string, plan bootstrapPlan, token, ver string) string {
	masterURL := plan.masterURL
	caPEM := plan.caPEM
	binName := "node_mix"
	serviceName := "node_mix"
	dataDir := "/var/lib/mixgate/node_mix"
	legacyDataDir := "/etc/mixgate/node_mix"
	menuScript := "node_mix_menu.sh"
	if role == models.NodeRoleMixel {
		binName = "mixel"
		serviceName = "mixel"
		dataDir = "/var/lib/mixgate/mixel"
		legacyDataDir = "/etc/mixgate/mixel"
		menuScript = "mixel_menu.sh"
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("MASTER_URL=" + shellSingleQuote(masterURL) + "\n")
	b.WriteString("ENROLL_TOKEN=" + shellSingleQuote(token) + "\n")
	b.WriteString("TARGET_VERSION=" + shellSingleQuote(ver) + "\n")
	b.WriteString("REPO_SLUG=\"${REPO_SLUG:-Mrzinex/MixGate}\"\n")
	b.WriteString("BIN_NAME=" + shellSingleQuote(binName) + "\n")
	b.WriteString("SERVICE_NAME=" + shellSingleQuote(serviceName) + "\n")
	b.WriteString("DATA_DIR=" + shellSingleQuote(dataDir) + "\n")
	b.WriteString("LEGACY_DATA_DIR=" + shellSingleQuote(legacyDataDir) + "\n")
	b.WriteString("CA_PIN=" + shellSingleQuote(plan.caPin) + "\n")
	b.WriteString("CURL_PIN=" + shellSingleQuote(plan.curlPin) + "\n")
	b.WriteString("MENU_SCRIPT=" + shellSingleQuote(menuScript) + "\n")
	b.WriteString("INSTALL_DIR=\"/usr/local/bin\"\n\n")
	b.WriteString("if [[ \"$(id -u)\" -ne 0 ]]; then\n")
	b.WriteString("  echo \"Error: this installer must be run as root.\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n\n")
	b.WriteString("detect_arch() {\n")
	b.WriteString("  local m\n")
	b.WriteString("  m=\"$(uname -m)\"\n")
	b.WriteString("  case \"${m}\" in\n")
	b.WriteString("    x86_64|amd64) echo \"amd64\" ;;\n")
	b.WriteString("    aarch64|arm64) echo \"arm64\" ;;\n")
	b.WriteString("    armv7l|armv7) echo \"armv7\" ;;\n")
	b.WriteString("    *) echo \"Unsupported architecture: ${m}\" >&2; exit 1 ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("}\n\n")
	b.WriteString("ARCH=\"$(detect_arch)\"\n")
	b.WriteString("TMP_DIR=\"$(mktemp -d)\"\n")
	b.WriteString("trap 'rm -rf \"${TMP_DIR}\"' EXIT\n\n")
	b.WriteString("enable_bbr() {\n")
	b.WriteString("  if ! command -v sysctl >/dev/null 2>&1; then\n")
	b.WriteString("    echo \"Warning: sysctl not found; skipping TCP BBR configuration.\"\n")
	b.WriteString("    return 0\n")
	b.WriteString("  fi\n")
	b.WriteString("  modprobe tcp_bbr 2>/dev/null || true\n")
	b.WriteString("  mkdir -p /etc/sysctl.d\n")
	b.WriteString("  cat > /etc/sysctl.d/99-mixgate-bbr.conf <<'BBREOF'\n")
	b.WriteString("net.core.default_qdisc = fq\n")
	b.WriteString("net.ipv4.tcp_congestion_control = bbr\n")
	b.WriteString("BBREOF\n")
	b.WriteString("  if sysctl -p /etc/sysctl.d/99-mixgate-bbr.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1; then\n")
	b.WriteString("    local cur_cc\n")
	b.WriteString("    cur_cc=\"$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)\"\n")
	b.WriteString("    if [[ \"${cur_cc}\" == \"bbr\" ]]; then\n")
	b.WriteString("      echo \"TCP BBR congestion control enabled.\"\n")
	b.WriteString("    else\n")
	b.WriteString("      echo \"Warning: TCP BBR unavailable on this kernel (current: ${cur_cc:-unknown}); continuing.\"\n")
	b.WriteString("    fi\n")
	b.WriteString("  else\n")
	b.WriteString("    echo \"Warning: sysctl BBR configuration skipped on restricted kernel; continuing.\"\n")
	b.WriteString("  fi\n")
	b.WriteString("  return 0\n")
	b.WriteString("}\n\n")
	b.WriteString("enable_bbr\n\n")
	if role != models.NodeRoleMixel {
		b.WriteString("install_node_deps() {\n")
		b.WriteString("  local missing=0\n")
		b.WriteString("  for bin in curl unzip iptables wg; do\n")
		b.WriteString("    if ! command -v \"${bin}\" >/dev/null 2>&1; then\n")
		b.WriteString("      missing=1\n")
		b.WriteString("      break\n")
		b.WriteString("    fi\n")
		b.WriteString("  done\n")
		b.WriteString("  if [[ \"${missing}\" -eq 1 ]]; then\n")
		b.WriteString("    if command -v apt-get >/dev/null 2>&1; then\n")
		b.WriteString("      export DEBIAN_FRONTEND=noninteractive\n")
		b.WriteString("      apt-get update -qq && apt-get install -y -qq wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    elif command -v dnf >/dev/null 2>&1; then\n")
		b.WriteString("      dnf install -y -q wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    elif command -v yum >/dev/null 2>&1; then\n")
		b.WriteString("      yum install -y -q wireguard-tools iptables curl unzip ca-certificates >/dev/null\n")
		b.WriteString("    fi\n")
		b.WriteString("  fi\n")
		b.WriteString("}\n\n")
		b.WriteString("install_xray_core() {\n")
		b.WriteString("  if [[ -x \"/usr/local/lib/mixgate/mg-engine\" && -f \"/usr/local/lib/mixgate/geoip.dat\" ]]; then\n")
		b.WriteString("    return 0\n")
		b.WriteString("  fi\n")
		b.WriteString("  local xasset\n")
		b.WriteString("  case \"${ARCH}\" in\n")
		b.WriteString("    amd64) xasset=\"Xray-linux-64.zip\" ;;\n")
		b.WriteString("    arm64) xasset=\"Xray-linux-arm64-v8a.zip\" ;;\n")
		b.WriteString("    armv7) xasset=\"Xray-linux-arm32-v7a.zip\" ;;\n")
		b.WriteString("    *) return 0 ;;\n")
		b.WriteString("  esac\n")
		b.WriteString("  echo \"Installing MixGate engine (${xasset})...\"\n")
		b.WriteString("  if curl -fsSL \"https://github.com/XTLS/Xray-core/releases/latest/download/${xasset}\" -o \"${TMP_DIR}/${xasset}\"; then\n")
		b.WriteString("    mkdir -p \"${TMP_DIR}/xray\" /usr/local/lib/mixgate\n")
		b.WriteString("    unzip -qo \"${TMP_DIR}/${xasset}\" -d \"${TMP_DIR}/xray\"\n")
		b.WriteString("    if [[ -f \"${TMP_DIR}/xray/xray\" ]]; then\n")
		b.WriteString("      install -m 0755 \"${TMP_DIR}/xray/xray\" /usr/local/lib/mixgate/mg-engine\n")
		b.WriteString("    fi\n")
		b.WriteString("    for dat in geoip.dat geosite.dat; do\n")
		b.WriteString("      if [[ -f \"${TMP_DIR}/xray/${dat}\" ]]; then\n")
		b.WriteString("        install -m 0644 \"${TMP_DIR}/xray/${dat}\" \"/usr/local/lib/mixgate/${dat}\"\n")
		b.WriteString("      fi\n")
		b.WriteString("    done\n")
		b.WriteString("  fi\n")
		b.WriteString("}\n\n")
		b.WriteString("install_node_deps\n")
		b.WriteString("install_xray_core\n\n")
	}
	b.WriteString("if [[ \"${TARGET_VERSION}\" == *\"-dev\"* || -z \"${TARGET_VERSION}\" ]]; then\n")
	b.WriteString("  RELEASE_BASE=\"https://github.com/${REPO_SLUG}/releases/latest/download\"\n")
	b.WriteString("else\n")
	b.WriteString("  RELEASE_BASE=\"https://github.com/${REPO_SLUG}/releases/download/${TARGET_VERSION}\"\n")
	b.WriteString("fi\n\n")
	b.WriteString("ASSET_NAME=\"${BIN_NAME}-linux-${ARCH}\"\n")
	b.WriteString("echo \"Downloading ${ASSET_NAME} from ${RELEASE_BASE}...\"\n")
	b.WriteString("curl -fsSL \"${RELEASE_BASE}/checksums.txt\" -o \"${TMP_DIR}/checksums.txt\"\n")
	b.WriteString("if [[ ! -s \"${TMP_DIR}/checksums.txt\" ]]; then\n")
	b.WriteString("  echo \"Error: checksums.txt is missing or empty\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("curl -fsSL \"${RELEASE_BASE}/${ASSET_NAME}\" -o \"${TMP_DIR}/${ASSET_NAME}\"\n\n")
	b.WriteString("ASSET_SUM=\"$(grep -E \"^[0-9a-fA-F]{64}[[:space:]]+\\*?${ASSET_NAME}$\" \"${TMP_DIR}/checksums.txt\" | head -n 1 || true)\"\n")
	b.WriteString("if [[ -z \"${ASSET_SUM}\" ]]; then\n")
	b.WriteString("  echo \"Error: checksum missing for ${ASSET_NAME} in checksums.txt\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("(cd \"${TMP_DIR}\" && printf '%s\\n' \"${ASSET_SUM}\" | sha256sum -c -)\n")
	b.WriteString("install -m 0755 \"${TMP_DIR}/${ASSET_NAME}\" \"${TMP_DIR}/${BIN_NAME}-bin\"\n")
	b.WriteString("curl -fsSL \"${RELEASE_BASE}/${MENU_SCRIPT}\" -o \"${TMP_DIR}/${MENU_SCRIPT}\"\n")
	b.WriteString("MENU_SUM=\"$(grep -E \"^[0-9a-fA-F]{64}[[:space:]]+\\*?${MENU_SCRIPT}$\" \"${TMP_DIR}/checksums.txt\" | head -n 1 || true)\"\n")
	b.WriteString("if [[ -z \"${MENU_SUM}\" ]]; then\n")
	b.WriteString("  echo \"Error: checksum missing for ${MENU_SCRIPT} in checksums.txt\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("(cd \"${TMP_DIR}\" && printf '%s\\n' \"${MENU_SUM}\" | sha256sum -c -)\n\n")
	b.WriteString("mkdir -p \"${DATA_DIR}\"\n")
	b.WriteString("chmod 0700 \"${DATA_DIR}\"\n")
	b.WriteString("if [[ -f \"${LEGACY_DATA_DIR}/agent.json\" && ! -f \"${DATA_DIR}/agent.json\" ]]; then\n")
	b.WriteString("  echo \"Note: legacy credentials found in ${LEGACY_DATA_DIR}; new credentials will be written to ${DATA_DIR} and the legacy directory is left untouched.\"\n")
	b.WriteString("fi\n\n")
	b.WriteString("PUBLIC_HOST=\"$(curl -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')\"\n")
	b.WriteString("ENROLL_ARGS=()\n")
	isHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(masterURL)), "https://")
	if caPEM != "" && isHTTPS {
		b.WriteString("cat > \"${TMP_DIR}/master-ca.crt\" <<'MIXGATE_CA_EOF'\n")
		b.WriteString(strings.TrimSpace(caPEM) + "\n")
		b.WriteString("MIXGATE_CA_EOF\n")
		b.WriteString("chmod 0600 \"${TMP_DIR}/master-ca.crt\"\n")
		b.WriteString("ENROLL_ARGS+=(--ca-cert \"${TMP_DIR}/master-ca.crt\")\n")
	}
	if plan.caPin != "" {
		b.WriteString("ENROLL_ARGS+=(--ca-pin \"${CA_PIN}\")\n")
	}
	if isHTTPS {
		b.WriteString("probe_master() {\n")
		if plan.curlPin != "" {
			b.WriteString("  curl -fsSL --pinnedpubkey \"${CURL_PIN}\" --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null\n")
		} else if plan.viaControl && caPEM != "" {
			b.WriteString("  curl -fsSL --cacert \"${TMP_DIR}/master-ca.crt\" --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null\n")
		} else if caPEM != "" {
			b.WriteString("  curl -fsSL --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null 2>&1 || curl -fsSL --cacert \"${TMP_DIR}/master-ca.crt\" --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null\n")
		} else {
			b.WriteString("  curl -fsSL --max-time 5 \"${MASTER_URL}/api/version\" >/dev/null\n")
		}
		b.WriteString("}\n")
		b.WriteString("if ! probe_master; then\n")
		b.WriteString("  echo \"Error: cannot reach a TLS-verified enrollment endpoint at ${MASTER_URL}. Nothing was installed. Check that the master HTTPS/control port is open in the firewall, then request a fresh enrollment command and retry.\" >&2\n")
		b.WriteString("  exit 1\n")
		b.WriteString("fi\n\n")
	}
	b.WriteString("if ! \"${TMP_DIR}/${BIN_NAME}-bin\" enroll --master \"${MASTER_URL}\" --token \"${ENROLL_TOKEN}\" --data-dir \"${DATA_DIR}\" --host \"${PUBLIC_HOST}\" \"${ENROLL_ARGS[@]}\"; then\n")
	b.WriteString("  echo \"Error: enrollment failed; no binary, menu script, or service was installed, so there is no half-installed agent to clean up. Fix the error above, request a fresh enrollment command (tokens are single-use), and re-run it.\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("if [[ ! -s \"${DATA_DIR}/agent.json\" ]]; then\n")
	b.WriteString("  echo \"Error: enrollment reported success but ${DATA_DIR}/agent.json is missing; nothing was installed. Request a fresh enrollment command and re-run it.\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n\n")
	b.WriteString("install -m 0755 \"${TMP_DIR}/${BIN_NAME}-bin\" \"${INSTALL_DIR}/${BIN_NAME}-bin\"\n")
	b.WriteString("install -m 0755 \"${TMP_DIR}/${MENU_SCRIPT}\" \"${INSTALL_DIR}/${BIN_NAME}\"\n")
	b.WriteString("printf '%s\\n' \"${MASTER_URL}\" > \"${DATA_DIR}/master_url\"\n")
	b.WriteString("printf '%s\\n' \"${TARGET_VERSION}\" > \"${DATA_DIR}/master_version\"\n\n")
	b.WriteString("cat > \"/etc/systemd/system/${SERVICE_NAME}.service\" <<EOF\n")
	b.WriteString("[Unit]\n")
	b.WriteString(fmt.Sprintf("Description=MixGate %s Agent\n", serviceName))
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("ExecStart=${INSTALL_DIR}/${BIN_NAME}-bin run --data-dir ${DATA_DIR}\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("LimitNOFILE=1048576\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	b.WriteString("EOF\n\n")
	b.WriteString("systemctl daemon-reload\n")
	b.WriteString("if ! systemctl enable --now \"${SERVICE_NAME}.service\"; then\n")
	b.WriteString("  echo \"Error: enrollment succeeded and credentials are in ${DATA_DIR}, but the ${SERVICE_NAME} service failed to start. Run 'systemctl status ${SERVICE_NAME}' and 'journalctl -u ${SERVICE_NAME} -n 50', fix the cause, then 'systemctl enable --now ${SERVICE_NAME}'. Do not re-run this bootstrap command; its token was already consumed.\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("echo \"${BIN_NAME} enrolled and started successfully. Run '${BIN_NAME}' for the management menu.\"\n")
	return b.String()
}
