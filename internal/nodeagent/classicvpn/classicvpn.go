package classicvpn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"mixgate/internal/agenthub"
)

type L2TPSettings struct {
	PSK        string `json:"psk"`
	SubnetCIDR string `json:"subnet_cidr"`
	DNS        string `json:"dns"`
	MTU        int    `json:"mtu"`
}

type IKEv2Settings struct {
	ServerID   string `json:"server_id"`
	SubnetCIDR string `json:"subnet_cidr"`
	DNS        string `json:"dns"`
	MTU        int    `json:"mtu"`
	CAPEM      string `json:"ca_pem,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
}

type OpenVPNSettings struct {
	Transport     string `json:"transport"`
	Cipher        string `json:"cipher"`
	AuthDigest    string `json:"auth_digest"`
	SubnetCIDR    string `json:"subnet_cidr"`
	DNS           string `json:"dns"`
	MTU           int    `json:"mtu"`
	TLSCryptKey   string `json:"tls_crypt_key"`
	CAPEM         string `json:"ca_pem,omitempty"`
	ServerCertPEM string `json:"server_cert_pem,omitempty"`
	ServerKeyPEM  string `json:"server_key_pem,omitempty"`
}

type ClientConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type RenderedFile struct {
	Path    string
	Content []byte
	Perm    os.FileMode
}

type Driver interface {
	ApplyFiles(files []RenderedFile) error
	RemoveFiles(paths []string) error
	ReloadService(service string) error
}

type MemoryDriver struct {
	mu        sync.RWMutex
	files     map[string]RenderedFile
	reloaded  []string
	ReloadErr error
}

func NewMemoryDriver() *MemoryDriver {
	return &MemoryDriver{files: make(map[string]RenderedFile)}
}

func (d *MemoryDriver) ApplyFiles(files []RenderedFile) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range files {
		cp := make([]byte, len(f.Content))
		copy(cp, f.Content)
		f.Content = cp
		d.files[f.Path] = f
	}
	return nil
}

func (d *MemoryDriver) RemoveFiles(paths []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, path := range paths {
		delete(d.files, path)
	}
	return nil
}

func (d *MemoryDriver) ReloadService(service string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reloaded = append(d.reloaded, service)
	return d.ReloadErr
}

func (d *MemoryDriver) Files() map[string]RenderedFile {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]RenderedFile, len(d.files))
	for k, v := range d.files {
		out[k] = v
	}
	return out
}

func (d *MemoryDriver) Reloaded() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.reloaded))
	copy(out, d.reloaded)
	return out
}

type Manager struct {
	root    string
	driver  Driver
	mu      sync.Mutex
	active  map[int64]string
	applied map[string]bool
}

func NewManager(dataDir string, driver Driver) *Manager {
	return NewManagerWithRoot(dataDir, "/", driver)
}

func NewManagerWithRoot(_ string, root string, driver Driver) *Manager {
	if driver == nil {
		driver = NewDefaultDriver()
	}
	if strings.TrimSpace(root) == "" {
		root = "/"
	}
	return &Manager{
		root:    root,
		driver:  driver,
		active:  make(map[int64]string),
		applied: make(map[string]bool),
	}
}

func (m *Manager) etcPath(parts ...string) string {
	all := append([]string{m.root, "etc"}, parts...)
	return filepath.Join(all...)
}

func GenerateTLSCryptKey() (string, error) {
	raw := make([]byte, 256)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < len(raw); i += 16 {
		b.WriteString(hex.EncodeToString(raw[i:i+16]) + "\n")
	}
	b.WriteString("-----END OpenVPN Static key V1-----\n")
	return b.String(), nil
}

type l2tpInbound struct {
	inb      agenthub.SyncInbound
	settings L2TPSettings
	clients  []ClientConfig
}

func (m *Manager) buildL2TPFiles(items []l2tpInbound) []RenderedFile {
	var ipsecConf strings.Builder
	ipsecConf.WriteString("config setup\n  charondebug=\"ike 1, knl 1, cfg 0\"\n  uniqueids=no\n\n")
	var ipsecSecrets strings.Builder
	var xl2tpdConf strings.Builder
	xl2tpdConf.WriteString("[global]\nport = 1701\n\n")
	var chap strings.Builder
	files := make([]RenderedFile, 0, len(items)+4)
	for _, item := range items {
		inb := item.inb
		settings := item.settings
		subnet := settings.SubnetCIDR
		if subnet == "" {
			subnet = "10.77.0.0/24"
		}
		dns := settings.DNS
		if dns == "" {
			dns = "1.1.1.1, 8.8.8.8"
		}
		mtu := settings.MTU
		if mtu <= 0 {
			mtu = 1400
		}
		localIP, rangeStart, rangeEnd := subnetRange(subnet)
		ipsecConf.WriteString(fmt.Sprintf("conn l2tp-%d\n  keyexchange=ikev1\n  authby=secret\n  type=transport\n  leftprotoport=17/1701\n  rightprotoport=17/%%any\n  auto=add\n\n", inb.InboundID))
		if strings.TrimSpace(settings.PSK) != "" {
			ipsecSecrets.WriteString(fmt.Sprintf(": PSK \"%s\"\n", escapeQuotes(settings.PSK)))
		}
		xl2tpdConf.WriteString(fmt.Sprintf("[lns l2tp-%d]\nip range = %s-%s\nlocal ip = %s\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = yes\npppoptfile = %s\n\n",
			inb.InboundID, rangeStart, rangeEnd, localIP, m.etcPath("ppp", fmt.Sprintf("options.xl2tpd.%d", inb.InboundID))))
		pppOpts := fmt.Sprintf("ms-dns %s\nmtu %d\nmru %d\nauth\nlock\nnodefaultroute\nproxyarp\n", strings.TrimSpace(strings.Split(dns, ",")[0]), mtu, mtu)
		files = append(files, RenderedFile{
			Path:    m.etcPath("ppp", fmt.Sprintf("options.xl2tpd.%d", inb.InboundID)),
			Content: []byte(pppOpts),
			Perm:    0o644,
		})
		for _, cl := range item.clients {
			if cl.Username == "" || cl.Password == "" {
				continue
			}
			chap.WriteString(fmt.Sprintf("%s * %s *\n", sanitizeToken(cl.Username), sanitizeToken(cl.Password)))
		}
	}
	files = append(files,
		RenderedFile{Path: m.etcPath("ipsec.conf"), Content: []byte(ipsecConf.String()), Perm: 0o644},
		RenderedFile{Path: m.etcPath("ipsec.secrets"), Content: []byte(ipsecSecrets.String()), Perm: 0o600},
		RenderedFile{Path: m.etcPath("xl2tpd", "xl2tpd.conf"), Content: []byte(xl2tpdConf.String()), Perm: 0o644},
		RenderedFile{Path: m.etcPath("ppp", "chap-secrets"), Content: []byte(chap.String()), Perm: 0o600},
	)
	return files
}

func (m *Manager) buildIKEv2Files(inb agenthub.SyncInbound, settings IKEv2Settings, clients []ClientConfig) []RenderedFile {
	subnet := settings.SubnetCIDR
	if subnet == "" {
		subnet = "10.78.0.0/24"
	}
	dns := settings.DNS
	if dns == "" {
		dns = "1.1.1.1"
	}
	serverID := settings.ServerID
	if serverID == "" {
		serverID = "vpn.mixgate.local"
	}
	certName := fmt.Sprintf("mixgate-%d-cert.pem", inb.InboundID)
	keyName := fmt.Sprintf("mixgate-%d-key.pem", inb.InboundID)
	caName := fmt.Sprintf("mixgate-%d-ca.pem", inb.InboundID)

	var b strings.Builder
	b.WriteString(fmt.Sprintf("connections {\n  ikev2-%d {\n    version = 2\n    pools = pool-%d\n    local {\n      auth = pubkey\n      id = %s\n", inb.InboundID, inb.InboundID, sanitizeToken(serverID)))
	if strings.TrimSpace(settings.CertPEM) != "" {
		b.WriteString(fmt.Sprintf("      certs = %s\n", certName))
	}
	b.WriteString("    }\n    remote {\n      auth = eap-mschapv2\n      eap_id = %any\n    }\n    children {\n      net {\n        local_ts = 0.0.0.0/0\n      }\n    }\n  }\n}\n")
	b.WriteString(fmt.Sprintf("pools {\n  pool-%d {\n    addrs = %s\n    dns = %s\n  }\n}\n", inb.InboundID, subnet, strings.TrimSpace(strings.Split(dns, ",")[0])))
	b.WriteString("secrets {\n")
	for i, cl := range clients {
		if cl.Username == "" || cl.Password == "" {
			continue
		}
		b.WriteString(fmt.Sprintf("  eap-%d-%d {\n    id = %s\n    secret = \"%s\"\n  }\n", inb.InboundID, i+1, sanitizeToken(cl.Username), escapeQuotes(cl.Password)))
	}
	if strings.TrimSpace(settings.KeyPEM) != "" {
		b.WriteString(fmt.Sprintf("  private-%d {\n    file = %s\n  }\n", inb.InboundID, keyName))
	}
	b.WriteString("}\n")

	files := []RenderedFile{{
		Path:    m.etcPath("swanctl", "conf.d", fmt.Sprintf("mixgate-ikev2-%d.conf", inb.InboundID)),
		Content: []byte(b.String()),
		Perm:    0o600,
	}}
	if strings.TrimSpace(settings.CAPEM) != "" {
		files = append(files, RenderedFile{Path: m.etcPath("swanctl", "x509ca", caName), Content: []byte(settings.CAPEM), Perm: 0o644})
	}
	if strings.TrimSpace(settings.CertPEM) != "" {
		files = append(files, RenderedFile{Path: m.etcPath("swanctl", "x509", certName), Content: []byte(settings.CertPEM), Perm: 0o644})
	}
	if strings.TrimSpace(settings.KeyPEM) != "" {
		files = append(files, RenderedFile{Path: m.etcPath("swanctl", "private", keyName), Content: []byte(settings.KeyPEM), Perm: 0o600})
	}
	return files
}

func (m *Manager) buildOpenVPNFiles(inb agenthub.SyncInbound, settings OpenVPNSettings, clients []ClientConfig) []RenderedFile {
	proto := strings.ToLower(strings.TrimSpace(settings.Transport))
	if proto != "tcp" {
		proto = "udp"
	}
	cipher := settings.Cipher
	if cipher == "" {
		cipher = "AES-256-GCM"
	}
	digest := settings.AuthDigest
	if digest == "" {
		digest = "SHA256"
	}
	subnet := settings.SubnetCIDR
	if subnet == "" {
		subnet = "10.79.0.0/24"
	}
	netIP, mask := cidrToNetworkMask(subnet)
	dns := strings.TrimSpace(strings.Split(settings.DNS, ",")[0])
	if dns == "" {
		dns = "1.1.1.1"
	}
	base := fmt.Sprintf("mixgate-%d", inb.InboundID)
	caPath := m.etcPath("openvpn", "server", base+"-ca.pem")
	certPath := m.etcPath("openvpn", "server", base+"-cert.pem")
	keyPath := m.etcPath("openvpn", "server", base+"-key.pem")
	taPath := m.etcPath("openvpn", "server", base+"-ta.key")
	usersPath := m.etcPath("openvpn", "server", base+".users")
	authPath := m.etcPath("openvpn", "server", base+"-auth.sh")

	var conf strings.Builder
	conf.WriteString(fmt.Sprintf("port %d\nproto %s\ndev tun\ntopology subnet\nserver %s %s\ndata-ciphers %s\nauth %s\n", inb.ListenPort, proto, netIP, mask, cipher, digest))
	conf.WriteString(fmt.Sprintf("ca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\n", caPath, certPath, keyPath))
	if strings.TrimSpace(settings.TLSCryptKey) != "" {
		conf.WriteString(fmt.Sprintf("tls-crypt %s\n", taPath))
	}
	conf.WriteString(fmt.Sprintf("script-security 2\nauth-user-pass-verify %s via-env\n", authPath))
	conf.WriteString(fmt.Sprintf("push \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS %s\"\nkeepalive 10 120\npersist-key\npersist-tun\nverify-client-cert none\nusername-as-common-name\n", dns))

	var users strings.Builder
	for _, cl := range clients {
		if cl.Username == "" || cl.Password == "" || strings.ContainsAny(cl.Username, ":\n\r") || strings.ContainsAny(cl.Password, "\n\r") {
			continue
		}
		users.WriteString(fmt.Sprintf("%s:%s\n", sanitizeToken(cl.Username), cl.Password))
	}
	authScript := fmt.Sprintf("#!/bin/sh\nset -eu\nusers_file=%q\nwhile IFS=: read -r stored_user stored_pass; do\n  if [ \"$stored_user\" = \"${username:-}\" ] && [ \"$stored_pass\" = \"${password:-}\" ]; then\n    exit 0\n  fi\ndone < \"$users_file\"\nexit 1\n", usersPath)

	files := []RenderedFile{
		{Path: m.etcPath("openvpn", "server", base+".conf"), Content: []byte(conf.String()), Perm: 0o600},
		{Path: usersPath, Content: []byte(users.String()), Perm: 0o600},
		{Path: authPath, Content: []byte(authScript), Perm: 0o700},
	}
	if strings.TrimSpace(settings.CAPEM) != "" {
		files = append(files, RenderedFile{Path: caPath, Content: []byte(settings.CAPEM), Perm: 0o644})
	}
	if strings.TrimSpace(settings.ServerCertPEM) != "" {
		files = append(files, RenderedFile{Path: certPath, Content: []byte(settings.ServerCertPEM), Perm: 0o644})
	}
	if strings.TrimSpace(settings.ServerKeyPEM) != "" {
		files = append(files, RenderedFile{Path: keyPath, Content: []byte(settings.ServerKeyPEM), Perm: 0o600})
	}
	if strings.TrimSpace(settings.TLSCryptKey) != "" {
		files = append(files, RenderedFile{Path: taPath, Content: []byte(settings.TLSCryptKey), Perm: 0o600})
	}
	return files
}

func BuildOpenVPNClientProfile(host string, port int, settings OpenVPNSettings, client ClientConfig) string {
	proto := strings.ToLower(strings.TrimSpace(settings.Transport))
	if proto != "tcp" {
		proto = "udp"
	}
	cipher := settings.Cipher
	if cipher == "" {
		cipher = "AES-256-GCM"
	}
	digest := settings.AuthDigest
	if digest == "" {
		digest = "SHA256"
	}

	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	b.WriteString(fmt.Sprintf("proto %s\n", proto))
	b.WriteString(fmt.Sprintf("remote %s %d\n", host, port))
	b.WriteString("resolv-retry infinite\n")
	b.WriteString("nobind\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	b.WriteString(fmt.Sprintf("data-ciphers %s\n", cipher))
	b.WriteString(fmt.Sprintf("auth %s\n", digest))
	b.WriteString("remote-cert-tls server\n")
	b.WriteString("<auth-user-pass>\n")
	b.WriteString(client.Username + "\n")
	b.WriteString(client.Password + "\n")
	b.WriteString("</auth-user-pass>\n")
	if settings.CAPEM != "" {
		b.WriteString("<ca>\n" + strings.TrimSpace(settings.CAPEM) + "\n</ca>\n")
	}
	if settings.TLSCryptKey != "" {
		b.WriteString("<tls-crypt>\n" + strings.TrimSpace(settings.TLSCryptKey) + "\n</tls-crypt>\n")
	}
	return b.String()
}

func BuildIKEv2MobileConfig(host string, settings IKEv2Settings, client ClientConfig) string {
	serverID := settings.ServerID
	if serverID == "" {
		serverID = host
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadDisplayName</key><string>MixGate IKEv2 (%s)</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>VPNType</key><string>IKEv2</string>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key><string>%s</string>
        <key>RemoteIdentifier</key><string>%s</string>
        <key>AuthenticationMethod</key><string>None</string>
        <key>ExtendedAuthEnabled</key><integer>1</integer>
        <key>AuthName</key><string>%s</string>
        <key>AuthPassword</key><string>%s</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>`, host, host, serverID, client.Username, client.Password)
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var files []RenderedFile
	services := make(map[string]bool)
	var l2tpItems []l2tpInbound
	nextActive := make(map[int64]string)

	for _, inb := range inbounds {
		if inb.Engine != "classic_vpn" || !inb.Enabled {
			continue
		}
		clients := make([]ClientConfig, 0, len(inb.Clients))
		for _, cl := range inb.Clients {
			if !cl.Enabled {
				continue
			}
			var cc ClientConfig
			if err := json.Unmarshal(cl.Config, &cc); err == nil && cc.Username != "" {
				clients = append(clients, cc)
			}
		}
		switch inb.Protocol {
		case "l2tp_ipsec":
			var st L2TPSettings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn l2tp inbound %d settings: %w", inb.InboundID, err)
			}
			l2tpItems = append(l2tpItems, l2tpInbound{inb: inb, settings: st, clients: clients})
			services["strongswan"] = true
			services["xl2tpd"] = true
		case "ikev2":
			var st IKEv2Settings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn ikev2 inbound %d settings: %w", inb.InboundID, err)
			}
			files = append(files, m.buildIKEv2Files(inb, st, clients)...)
			services["strongswan"] = true
			services["swanctl"] = true
		case "openvpn":
			var st OpenVPNSettings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn openvpn inbound %d settings: %w", inb.InboundID, err)
			}
			files = append(files, m.buildOpenVPNFiles(inb, st, clients)...)
			services[fmt.Sprintf("openvpn-server@mixgate-%d", inb.InboundID)] = true
		default:
			continue
		}
		nextActive[inb.InboundID] = inb.Protocol
	}
	if len(l2tpItems) > 0 {
		files = append(files, m.buildL2TPFiles(l2tpItems)...)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	if err := m.driver.ApplyFiles(files); err != nil {
		return fmt.Errorf("classicvpn apply files: %w", err)
	}
	nextApplied := make(map[string]bool, len(files))
	for _, f := range files {
		nextApplied[f.Path] = true
	}
	var stale []string
	for path := range m.applied {
		if !nextApplied[path] {
			stale = append(stale, path)
		}
	}
	sort.Strings(stale)
	var errs []error
	if len(stale) > 0 {
		if err := m.driver.RemoveFiles(stale); err != nil {
			errs = append(errs, fmt.Errorf("classicvpn remove stale files: %w", err))
		}
	}
	m.applied = nextApplied
	m.active = nextActive

	ordered := make([]string, 0, len(services))
	for svc := range services {
		ordered = append(ordered, svc)
	}
	sort.Strings(ordered)
	for _, svc := range ordered {
		if err := m.driver.ReloadService(svc); err != nil {
			errs = append(errs, fmt.Errorf("classicvpn reload %s: %w", svc, err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = make(map[int64]string)
}

func subnetRange(cidr string) (localIP, startIP, endIP string) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "10.77.0.1", "10.77.0.10", "10.77.0.250"
	}
	b := ipNet.IP.To4()
	return fmt.Sprintf("%d.%d.%d.1", b[0], b[1], b[2]),
		fmt.Sprintf("%d.%d.%d.10", b[0], b[1], b[2]),
		fmt.Sprintf("%d.%d.%d.250", b[0], b[1], b[2])
}

func cidrToNetworkMask(cidr string) (string, string) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ipNet.IP.To4() == nil {
		return "10.79.0.0", "255.255.255.0"
	}
	m := ipNet.Mask
	return ipNet.IP.To4().String(), fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func sanitizeToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeQuotes(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", ""), "\"", "")
}
