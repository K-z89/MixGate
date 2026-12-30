package classicvpn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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

type stopDriver interface {
	StopService(service string) error
}

type readDriver interface {
	ReadFile(path string) ([]byte, error)
}

type managedFilesDriver interface {
	ManagedFiles(root string) ([]string, error)
}

const managedMarker = "# mixgate-managed"

type MemoryDriver struct {
	mu        sync.RWMutex
	files     map[string]RenderedFile
	reloaded  []string
	stopped   []string
	removed   []string
	ApplyErr  error
	RemoveErr error
	ReloadErr error
	StopErr   error
}

func NewMemoryDriver() *MemoryDriver {
	return &MemoryDriver{files: make(map[string]RenderedFile)}
}

func (d *MemoryDriver) ApplyFiles(files []RenderedFile) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ApplyErr != nil {
		return d.ApplyErr
	}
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
	if d.RemoveErr != nil {
		return d.RemoveErr
	}
	for _, path := range paths {
		delete(d.files, path)
		d.removed = append(d.removed, path)
	}
	return nil
}

func (d *MemoryDriver) ReloadService(service string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reloaded = append(d.reloaded, service)
	return d.ReloadErr
}

func (d *MemoryDriver) StopService(service string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = append(d.stopped, service)
	return d.StopErr
}

func (d *MemoryDriver) ReadFile(path string) ([]byte, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	f, ok := d.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	cp := make([]byte, len(f.Content))
	copy(cp, f.Content)
	return cp, nil
}

func (d *MemoryDriver) ManagedFiles(root string) ([]string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []string
	for path, f := range d.files {
		if isManagedPath(root, path, f.Content) {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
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

func (d *MemoryDriver) Stopped() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.stopped))
	copy(out, d.stopped)
	return out
}

func (d *MemoryDriver) Removed() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.removed))
	copy(out, d.removed)
	return out
}

type Manager struct {
	root     string
	driver   Driver
	mu       sync.Mutex
	active   map[int64]string
	applied  map[string]bool
	services map[string]bool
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
		root:     root,
		driver:   driver,
		active:   make(map[int64]string),
		applied:  make(map[string]bool),
		services: make(map[string]bool),
	}
}

func (m *Manager) etcPath(parts ...string) string {
	all := append([]string{m.root, "etc"}, parts...)
	return filepath.Join(all...)
}

func (m *Manager) ActiveInbounds() map[int64]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int64]string, len(m.active))
	for k, v := range m.active {
		out[k] = v
	}
	return out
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

func ValidateUsername(username string) error {
	if len(username) == 0 || len(username) > 64 {
		return fmt.Errorf("username must be 1-64 characters")
	}
	for i, r := range username {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@'
		if !ok {
			return fmt.Errorf("username contains forbidden character %q", r)
		}
		if i == 0 && (r == '-' || r == '.') {
			return fmt.Errorf("username must not start with %q", r)
		}
	}
	return nil
}

func validateSecretValue(field, value string) error {
	if len(value) == 0 || len(value) > 256 {
		return fmt.Errorf("%s must be 1-256 characters", field)
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\'' || r == '\\' || r == '`' {
			return fmt.Errorf("%s contains forbidden character %q", field, r)
		}
	}
	return nil
}

func ValidateClientCredentials(username, password string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	return validateSecretValue("password", password)
}

func ValidatePreSharedKey(psk string) error {
	return validateSecretValue("psk", psk)
}

func validateMTU(mtu int) (int, error) {
	if mtu == 0 {
		return 1400, nil
	}
	if mtu < 576 || mtu > 9000 {
		return 0, fmt.Errorf("mtu %d out of range 576-9000", mtu)
	}
	return mtu, nil
}

func parseSubnet(cidr, fallback string) (netip.Prefix, error) {
	raw := strings.TrimSpace(cidr)
	if raw == "" {
		raw = fallback
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid subnet_cidr %q: %w", cidr, err)
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("subnet_cidr %q must be IPv4", cidr)
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("subnet_cidr %q prefix length must be /8-/30", cidr)
	}
	return prefix.Masked(), nil
}

func parseDNS(raw, fallback string) ([]string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = fallback
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		addr, err := netip.ParseAddr(trimmed)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid dns address %q", trimmed)
		}
		out = append(out, addr.String())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("dns must not be empty")
	}
	return out, nil
}

func subnetRange(prefix netip.Prefix) (localIP, startIP, endIP string) {
	base := prefix.Addr().As4()
	network := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << uint(32-prefix.Bits())
	startOffset := uint32(2)
	if size >= 128 {
		startOffset = 10
	}
	endOffset := size - 2
	if prefix.Bits() == 24 {
		endOffset = 250
	}
	if endOffset > startOffset+4093 {
		endOffset = startOffset + 4093
	}
	format := func(offset uint32) string {
		v := network + offset
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
	}
	return format(1), format(startOffset), format(endOffset)
}

func cidrToNetworkMask(prefix netip.Prefix) (string, string) {
	bits := prefix.Bits()
	mask := uint32(0xffffffff) << uint(32-bits)
	maskAddr := netip.AddrFrom4([4]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)})
	return prefix.Addr().String(), maskAddr.String()
}

var serverIDRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

func validateServerID(serverID string) (string, error) {
	value := strings.TrimSpace(serverID)
	if value == "" {
		return "vpn.mixgate.local", nil
	}
	if len(value) > 253 || !serverIDRe.MatchString(value) || strings.Contains(value, "..") {
		return "", fmt.Errorf("invalid server_id %q", serverID)
	}
	return value, nil
}

var openVPNCiphers = map[string]bool{
	"AES-256-GCM":       true,
	"AES-128-GCM":       true,
	"AES-256-CBC":       true,
	"AES-128-CBC":       true,
	"CHACHA20-POLY1305": true,
}

var openVPNDigests = map[string]bool{
	"SHA256": true,
	"SHA384": true,
	"SHA512": true,
}

func validateOpenVPNCipher(cipher string) (string, error) {
	value := strings.ToUpper(strings.TrimSpace(cipher))
	if value == "" {
		return "AES-256-GCM", nil
	}
	if !openVPNCiphers[value] {
		return "", fmt.Errorf("unsupported openvpn cipher %q", cipher)
	}
	return value, nil
}

func validateOpenVPNDigest(digest string) (string, error) {
	value := strings.ToUpper(strings.TrimSpace(digest))
	if value == "" {
		return "SHA256", nil
	}
	if !openVPNDigests[value] {
		return "", fmt.Errorf("unsupported openvpn auth digest %q", digest)
	}
	return value, nil
}

func validateTransport(transport string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(transport))
	if value == "" {
		return "udp", nil
	}
	if value != "udp" && value != "tcp" {
		return "", fmt.Errorf("unsupported openvpn transport %q", transport)
	}
	return value, nil
}

var tlsCryptLineRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func validateTLSCryptKey(key string) error {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return nil
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "-----BEGIN OpenVPN Static key V1-----" || strings.TrimSpace(lines[len(lines)-1]) != "-----END OpenVPN Static key V1-----" {
		return fmt.Errorf("tls_crypt_key is not a valid OpenVPN static key")
	}
	for _, line := range lines[1 : len(lines)-1] {
		if !tlsCryptLineRe.MatchString(strings.TrimSpace(line)) {
			return fmt.Errorf("tls_crypt_key contains invalid key material")
		}
	}
	return nil
}

type certMaterial struct {
	ca   string
	cert string
	key  string
}

func (m *Manager) resolveCerts(inboundID int64, caPEM, certPEM, keyPEM, caPath, certPath, keyPath, serverName string, requireCA bool, validateIdentity bool) (certMaterial, error) {
	caPEM = strings.TrimSpace(caPEM)
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if caPEM != "" || certPEM != "" || keyPEM != "" {
		if certPEM == "" || keyPEM == "" || (requireCA && caPEM == "") {
			return certMaterial{}, fmt.Errorf("classicvpn inbound %d has incomplete provisioned certificate material", inboundID)
		}
		material := certMaterial{ca: caPEM, cert: certPEM, key: keyPEM}
		if err := validateCertMaterial(material, serverName, requireCA, validateIdentity); err != nil {
			return certMaterial{}, fmt.Errorf("classicvpn inbound %d provisioned certificate material: %w", inboundID, err)
		}
		return material, nil
	}
	existing := certMaterial{}
	if reader, ok := m.driver.(readDriver); ok {
		for _, item := range []struct {
			path string
			dst  *string
		}{{caPath, &existing.ca}, {certPath, &existing.cert}, {keyPath, &existing.key}} {
			raw, err := reader.ReadFile(item.path)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return certMaterial{}, fmt.Errorf("classicvpn inbound %d read existing %s: %w", inboundID, item.path, err)
			}
			if err == nil {
				*item.dst = strings.TrimSpace(string(raw))
			}
		}
	}
	if existing.cert != "" && existing.key != "" && (!requireCA || existing.ca != "") {
		if err := validateCertMaterial(existing, serverName, requireCA, validateIdentity); err == nil {
			return existing, nil
		}
	} else if existing.ca != "" || existing.cert != "" || existing.key != "" {
		return certMaterial{}, fmt.Errorf("classicvpn inbound %d has incomplete existing certificate material on disk; refusing to rotate it silently", inboundID)
	}
	ca, cert, key, err := generateServerCerts(serverName)
	if err != nil {
		return certMaterial{}, fmt.Errorf("classicvpn inbound %d generate server certificate: %w", inboundID, err)
	}
	return certMaterial{ca: strings.TrimSpace(ca), cert: strings.TrimSpace(cert), key: strings.TrimSpace(key)}, nil
}

type l2tpInbound struct {
	inb      agenthub.SyncInbound
	settings L2TPSettings
	clients  []ClientConfig
}

func (m *Manager) buildL2TPFiles(items []l2tpInbound) ([]RenderedFile, error) {
	var ipsecConf strings.Builder
	ipsecConf.WriteString("config setup\n  charondebug=\"ike 1, knl 1, cfg 0\"\n  uniqueids=no\n\n")
	var ipsecSecrets strings.Builder
	ipsecSecrets.WriteString(managedMarker + "\n")
	var xl2tpdConf strings.Builder
	xl2tpdConf.WriteString("[global]\nport = 1701\n\n")
	var chap strings.Builder
	chap.WriteString(managedMarker + "\n")
	files := make([]RenderedFile, 0, len(items)+4)
	for _, item := range items {
		inb := item.inb
		settings := item.settings
		if err := ValidatePreSharedKey(settings.PSK); err != nil {
			return nil, fmt.Errorf("classicvpn l2tp inbound %d: %w", inb.InboundID, err)
		}
		prefix, err := parseSubnet(settings.SubnetCIDR, "10.77.0.0/24")
		if err != nil {
			return nil, fmt.Errorf("classicvpn l2tp inbound %d: %w", inb.InboundID, err)
		}
		dnsList, err := parseDNS(settings.DNS, "1.1.1.1, 8.8.8.8")
		if err != nil {
			return nil, fmt.Errorf("classicvpn l2tp inbound %d: %w", inb.InboundID, err)
		}
		mtu, err := validateMTU(settings.MTU)
		if err != nil {
			return nil, fmt.Errorf("classicvpn l2tp inbound %d: %w", inb.InboundID, err)
		}
		localIP, rangeStart, rangeEnd := subnetRange(prefix)
		ipsecConf.WriteString(fmt.Sprintf("conn l2tp-%d\n  keyexchange=ikev1\n  authby=secret\n  type=transport\n  leftprotoport=17/1701\n  rightprotoport=17/%%any\n  auto=add\n\n", inb.InboundID))
		ipsecSecrets.WriteString(fmt.Sprintf(": PSK \"%s\"\n", settings.PSK))
		xl2tpdConf.WriteString(fmt.Sprintf("[lns l2tp-%d]\nip range = %s-%s\nlocal ip = %s\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = yes\npppoptfile = %s\n\n",
			inb.InboundID, rangeStart, rangeEnd, localIP, m.etcPath("ppp", fmt.Sprintf("options.xl2tpd.%d", inb.InboundID))))
		var pppOpts strings.Builder
		for _, dns := range dnsList {
			pppOpts.WriteString("ms-dns " + dns + "\n")
		}
		pppOpts.WriteString(fmt.Sprintf("mtu %d\nmru %d\nauth\nlock\nnodefaultroute\nproxyarp\n", mtu, mtu))
		files = append(files, RenderedFile{
			Path:    m.etcPath("ppp", fmt.Sprintf("options.xl2tpd.%d", inb.InboundID)),
			Content: []byte(pppOpts.String()),
			Perm:    0o644,
		})
		for _, cl := range item.clients {
			chap.WriteString(fmt.Sprintf("%s * %s *\n", cl.Username, cl.Password))
		}
	}
	files = append(files,
		RenderedFile{Path: m.etcPath("ipsec.conf"), Content: []byte(ipsecConf.String()), Perm: 0o644},
		RenderedFile{Path: m.etcPath("ipsec.secrets"), Content: []byte(ipsecSecrets.String()), Perm: 0o600},
		RenderedFile{Path: m.etcPath("xl2tpd", "xl2tpd.conf"), Content: []byte(xl2tpdConf.String()), Perm: 0o644},
		RenderedFile{Path: m.etcPath("ppp", "chap-secrets"), Content: []byte(chap.String()), Perm: 0o600},
	)
	return files, nil
}

func (m *Manager) buildIKEv2Files(inb agenthub.SyncInbound, settings IKEv2Settings, clients []ClientConfig) ([]RenderedFile, error) {
	prefix, err := parseSubnet(settings.SubnetCIDR, "10.78.0.0/24")
	if err != nil {
		return nil, fmt.Errorf("classicvpn ikev2 inbound %d: %w", inb.InboundID, err)
	}
	dnsList, err := parseDNS(settings.DNS, "1.1.1.1")
	if err != nil {
		return nil, fmt.Errorf("classicvpn ikev2 inbound %d: %w", inb.InboundID, err)
	}
	if _, err := validateMTU(settings.MTU); err != nil {
		return nil, fmt.Errorf("classicvpn ikev2 inbound %d: %w", inb.InboundID, err)
	}
	serverID, err := validateServerID(settings.ServerID)
	if err != nil {
		return nil, fmt.Errorf("classicvpn ikev2 inbound %d: %w", inb.InboundID, err)
	}
	certName := fmt.Sprintf("mixgate-%d-cert.pem", inb.InboundID)
	keyName := fmt.Sprintf("mixgate-%d-key.pem", inb.InboundID)
	caName := fmt.Sprintf("mixgate-%d-ca.pem", inb.InboundID)
	caPath := m.etcPath("swanctl", "x509ca", caName)
	certPath := m.etcPath("swanctl", "x509", certName)
	keyPath := m.etcPath("swanctl", "private", keyName)
	certs, err := m.resolveCerts(inb.InboundID, settings.CAPEM, settings.CertPEM, settings.KeyPEM, caPath, certPath, keyPath, serverID, false, true)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("connections {\n  ikev2-%d {\n    version = 2\n    pools = pool-%d\n    local {\n      auth = pubkey\n      id = \"%s\"\n      certs = %s\n    }\n    remote {\n      auth = eap-mschapv2\n      eap_id = %%any\n    }\n    children {\n      net {\n        local_ts = 0.0.0.0/0\n      }\n    }\n  }\n}\n", inb.InboundID, inb.InboundID, serverID, certName))
	b.WriteString(fmt.Sprintf("pools {\n  pool-%d {\n    addrs = %s\n    dns = %s\n  }\n}\n", inb.InboundID, prefix.String(), strings.Join(dnsList, ", ")))
	b.WriteString("secrets {\n")
	for i, cl := range clients {
		b.WriteString(fmt.Sprintf("  eap-%d-%d {\n    id = \"%s\"\n    secret = \"%s\"\n  }\n", inb.InboundID, i+1, cl.Username, cl.Password))
	}
	b.WriteString(fmt.Sprintf("  private-%d {\n    file = %s\n  }\n", inb.InboundID, keyName))
	b.WriteString("}\n")

	files := []RenderedFile{{
		Path:    m.etcPath("swanctl", "conf.d", fmt.Sprintf("mixgate-ikev2-%d.conf", inb.InboundID)),
		Content: []byte(b.String()),
		Perm:    0o600,
	}}
	if certs.ca != "" {
		files = append(files, RenderedFile{Path: caPath, Content: []byte(certs.ca + "\n"), Perm: 0o644})
	}
	files = append(files,
		RenderedFile{Path: certPath, Content: []byte(certs.cert + "\n"), Perm: 0o644},
		RenderedFile{Path: keyPath, Content: []byte(certs.key + "\n"), Perm: 0o600},
	)
	return files, nil
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func (m *Manager) buildOpenVPNFiles(inb agenthub.SyncInbound, settings OpenVPNSettings, clients []ClientConfig) ([]RenderedFile, error) {
	if inb.ListenPort < 1 || inb.ListenPort > 65535 {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: invalid listen port %d", inb.InboundID, inb.ListenPort)
	}
	proto, err := validateTransport(settings.Transport)
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	cipher, err := validateOpenVPNCipher(settings.Cipher)
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	digest, err := validateOpenVPNDigest(settings.AuthDigest)
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	prefix, err := parseSubnet(settings.SubnetCIDR, "10.79.0.0/24")
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	netIP, mask := cidrToNetworkMask(prefix)
	dnsList, err := parseDNS(settings.DNS, "1.1.1.1")
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	mtu, err := validateMTU(settings.MTU)
	if err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	if err := validateTLSCryptKey(settings.TLSCryptKey); err != nil {
		return nil, fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
	}
	base := fmt.Sprintf("mixgate-%d", inb.InboundID)
	caPath := m.etcPath("openvpn", "server", base+"-ca.pem")
	certPath := m.etcPath("openvpn", "server", base+"-cert.pem")
	keyPath := m.etcPath("openvpn", "server", base+"-key.pem")
	taPath := m.etcPath("openvpn", "server", base+"-ta.key")
	usersPath := m.etcPath("openvpn", "server", base+".users")
	authPath := m.etcPath("openvpn", "server", base+"-auth.sh")
	certs, err := m.resolveCerts(inb.InboundID, settings.CAPEM, settings.ServerCertPEM, settings.ServerKeyPEM, caPath, certPath, keyPath, base+".mixgate.local", true, false)
	if err != nil {
		return nil, err
	}

	var conf strings.Builder
	conf.WriteString(fmt.Sprintf("port %d\nproto %s\ndev tun\ntun-mtu %d\ntopology subnet\nserver %s %s\ndata-ciphers %s\nauth %s\n", inb.ListenPort, proto, mtu, netIP, mask, cipher, digest))
	conf.WriteString(fmt.Sprintf("ca %s\ncert %s\nkey %s\ndh none\necdh-curve prime256v1\ntls-version-min 1.2\n", caPath, certPath, keyPath))
	if strings.TrimSpace(settings.TLSCryptKey) != "" {
		conf.WriteString(fmt.Sprintf("tls-crypt %s\n", taPath))
	}
	conf.WriteString(fmt.Sprintf("script-security 2\nauth-user-pass-verify %s via-env\nverify-client-cert none\nusername-as-common-name\n", authPath))
	conf.WriteString("push \"redirect-gateway def1 bypass-dhcp\"\n")
	for _, dns := range dnsList {
		conf.WriteString(fmt.Sprintf("push \"dhcp-option DNS %s\"\n", dns))
	}
	conf.WriteString("keepalive 10 120\npersist-key\npersist-tun\n")

	var users strings.Builder
	for _, cl := range clients {
		users.WriteString(fmt.Sprintf("%s:%s\n", cl.Username, cl.Password))
	}
	authScript := "#!/bin/sh\nset -eu\nusers_file=" + shellSingleQuote(usersPath) + "\n" +
		"if [ -z \"${username:-}\" ] || [ -z \"${password:-}\" ]; then\n  exit 1\nfi\n" +
		"while IFS=: read -r stored_user stored_pass || [ -n \"$stored_user\" ]; do\n" +
		"  if [ \"$stored_user\" = \"$username\" ] && [ \"$stored_pass\" = \"$password\" ]; then\n    exit 0\n  fi\n" +
		"done < \"$users_file\"\nexit 1\n"

	files := []RenderedFile{
		{Path: m.etcPath("openvpn", "server", base+".conf"), Content: []byte(conf.String()), Perm: 0o600},
		{Path: usersPath, Content: []byte(users.String()), Perm: 0o600},
		{Path: authPath, Content: []byte(authScript), Perm: 0o700},
		{Path: caPath, Content: []byte(certs.ca + "\n"), Perm: 0o644},
		{Path: certPath, Content: []byte(certs.cert + "\n"), Perm: 0o644},
		{Path: keyPath, Content: []byte(certs.key + "\n"), Perm: 0o600},
	}
	if strings.TrimSpace(settings.TLSCryptKey) != "" {
		files = append(files, RenderedFile{Path: taPath, Content: []byte(strings.TrimSpace(settings.TLSCryptKey) + "\n"), Perm: 0o600})
	}
	return files, nil
}

func stripControlAndSpace(value string) string {
	for i, r := range value {
		if r <= 0x20 || r == 0x7f {
			return value[:i]
		}
	}
	return value
}

var pemLineRe = regexp.MustCompile(`^(-----BEGIN [A-Za-z0-9 ]+-----|-----END [A-Za-z0-9 ]+-----|[A-Za-z0-9+/=_-]+)$`)

func sanitizePEMBlock(value string) string {
	var kept []string
	for _, line := range strings.Split(value, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && pemLineRe.MatchString(trimmed) {
			kept = append(kept, trimmed)
		}
	}
	return strings.Join(kept, "\n")
}

func BuildOpenVPNClientProfile(host string, port int, settings OpenVPNSettings, client ClientConfig) string {
	proto, err := validateTransport(settings.Transport)
	if err != nil {
		proto = "udp"
	}
	cipher, err := validateOpenVPNCipher(settings.Cipher)
	if err != nil {
		cipher = "AES-256-GCM"
	}
	digest, err := validateOpenVPNDigest(settings.AuthDigest)
	if err != nil {
		digest = "SHA256"
	}
	safeHost := stripControlAndSpace(host)
	username := stripControlAndSpace(client.Username)
	password := stripControlAndSpace(client.Password)

	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	b.WriteString(fmt.Sprintf("proto %s\n", proto))
	b.WriteString(fmt.Sprintf("remote %s %d\n", safeHost, port))
	b.WriteString("resolv-retry infinite\n")
	b.WriteString("nobind\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	b.WriteString(fmt.Sprintf("data-ciphers %s\n", cipher))
	b.WriteString(fmt.Sprintf("auth %s\n", digest))
	if mtu, err := validateMTU(settings.MTU); err == nil {
		b.WriteString(fmt.Sprintf("tun-mtu %d\n", mtu))
	}
	b.WriteString("remote-cert-tls server\n")
	b.WriteString("auth-nocache\n")
	if username != "" && password != "" {
		b.WriteString("<auth-user-pass>\n")
		b.WriteString(username + "\n")
		b.WriteString(password + "\n")
		b.WriteString("</auth-user-pass>\n")
	}
	if ca := sanitizePEMBlock(settings.CAPEM); ca != "" {
		b.WriteString("<ca>\n" + ca + "\n</ca>\n")
	}
	if ta := sanitizePEMBlock(settings.TLSCryptKey); ta != "" {
		b.WriteString("<tls-crypt>\n" + ta + "\n</tls-crypt>\n")
	}
	return b.String()
}

func xmlEscape(value string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(value))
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
</plist>`, xmlEscape(host), xmlEscape(host), xmlEscape(serverID), xmlEscape(client.Username), xmlEscape(client.Password))
}

func (m *Manager) stopService(service string) error {
	driver, ok := m.driver.(stopDriver)
	if !ok {
		return fmt.Errorf("classicvpn driver cannot stop service %s", service)
	}
	if err := driver.StopService(service); err != nil {
		return fmt.Errorf("classicvpn stop %s: %w", service, err)
	}
	return nil
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var files []RenderedFile
	services := make(map[string]bool)
	var l2tpItems []l2tpInbound
	nextActive := make(map[int64]string)
	seenInbound := make(map[int64]bool)
	chapCredentials := make(map[string]string)
	openVPNBindings := make(map[string]int64)
	hasL2TP := false
	hasIKEv2 := false

	for _, inb := range inbounds {
		if inb.Engine != "classic_vpn" || !inb.Enabled {
			continue
		}
		if inb.InboundID <= 0 {
			return fmt.Errorf("classicvpn inbound id %d is invalid", inb.InboundID)
		}
		if seenInbound[inb.InboundID] {
			return fmt.Errorf("classicvpn inbound %d appears more than once in sync state", inb.InboundID)
		}
		seenInbound[inb.InboundID] = true
		clients := make([]ClientConfig, 0, len(inb.Clients))
		seenUsername := make(map[string]bool)
		for _, cl := range inb.Clients {
			if !cl.Enabled {
				continue
			}
			var cc ClientConfig
			if err := json.Unmarshal(cl.Config, &cc); err != nil {
				return fmt.Errorf("classicvpn inbound %d client %d config: %w", inb.InboundID, cl.ClientID, err)
			}
			if err := ValidateClientCredentials(cc.Username, cc.Password); err != nil {
				return fmt.Errorf("classicvpn inbound %d client %d: %w", inb.InboundID, cl.ClientID, err)
			}
			if seenUsername[cc.Username] {
				return fmt.Errorf("classicvpn inbound %d has duplicate username %q", inb.InboundID, cc.Username)
			}
			seenUsername[cc.Username] = true
			clients = append(clients, cc)
		}
		switch inb.Protocol {
		case "l2tp_ipsec":
			if hasL2TP {
				return fmt.Errorf("classicvpn supports only one enabled l2tp_ipsec inbound per node because xl2tpd and IPsec transport use fixed UDP ports")
			}
			hasL2TP = true
			var st L2TPSettings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn l2tp inbound %d settings: %w", inb.InboundID, err)
			}
			for _, cc := range clients {
				if existing, ok := chapCredentials[cc.Username]; ok && existing != cc.Password {
					return fmt.Errorf("classicvpn l2tp username %q has conflicting passwords across inbounds", cc.Username)
				}
				chapCredentials[cc.Username] = cc.Password
			}
			l2tpItems = append(l2tpItems, l2tpInbound{inb: inb, settings: st, clients: clients})
			services["strongswan"] = true
			services["xl2tpd"] = true
		case "ikev2":
			hasIKEv2 = true
			var st IKEv2Settings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn ikev2 inbound %d settings: %w", inb.InboundID, err)
			}
			built, err := m.buildIKEv2Files(inb, st, clients)
			if err != nil {
				return err
			}
			files = append(files, built...)
			services["strongswan"] = true
			services["swanctl"] = true
		case "openvpn":
			var st OpenVPNSettings
			if err := json.Unmarshal(inb.Settings, &st); err != nil {
				return fmt.Errorf("classicvpn openvpn inbound %d settings: %w", inb.InboundID, err)
			}
			transport, err := validateTransport(st.Transport)
			if err != nil {
				return fmt.Errorf("classicvpn openvpn inbound %d: %w", inb.InboundID, err)
			}
			binding := fmt.Sprintf("%s/%d", transport, inb.ListenPort)
			if otherID, ok := openVPNBindings[binding]; ok {
				return fmt.Errorf("classicvpn openvpn inbounds %d and %d both bind %s", otherID, inb.InboundID, binding)
			}
			openVPNBindings[binding] = inb.InboundID
			built, err := m.buildOpenVPNFiles(inb, st, clients)
			if err != nil {
				return err
			}
			files = append(files, built...)
			services[fmt.Sprintf("openvpn-server@mixgate-%d", inb.InboundID)] = true
		default:
			return fmt.Errorf("classicvpn inbound %d has unsupported protocol %q", inb.InboundID, inb.Protocol)
		}
		nextActive[inb.InboundID] = inb.Protocol
	}
	if hasL2TP || hasIKEv2 {
		for binding, inboundID := range openVPNBindings {
			if binding == "udp/500" || binding == "udp/4500" || (hasL2TP && binding == "udp/1701") {
				return fmt.Errorf("classicvpn openvpn inbound %d binding %s conflicts with IPsec/L2TP on this node", inboundID, binding)
			}
		}
	}
	if len(l2tpItems) > 0 {
		built, err := m.buildL2TPFiles(l2tpItems)
		if err != nil {
			return err
		}
		files = append(files, built...)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	nextApplied := make(map[string]bool, len(files))
	for _, f := range files {
		if nextApplied[f.Path] {
			return fmt.Errorf("classicvpn generated duplicate file path %s", f.Path)
		}
		nextApplied[f.Path] = true
	}

	staleSet := make(map[string]bool)
	for path := range m.applied {
		if !nextApplied[path] {
			staleSet[path] = true
		}
	}
	if scanner, ok := m.driver.(managedFilesDriver); ok {
		managed, err := scanner.ManagedFiles(m.root)
		if err != nil {
			return fmt.Errorf("classicvpn scan managed files: %w", err)
		}
		for _, path := range managed {
			if !nextApplied[path] {
				staleSet[path] = true
			}
		}
	}

	if err := m.driver.ApplyFiles(files); err != nil {
		return fmt.Errorf("classicvpn apply files: %w", err)
	}

	var errs []error
	stale := make([]string, 0, len(staleSet))
	for path := range staleSet {
		stale = append(stale, path)
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		if err := m.driver.RemoveFiles(stale); err != nil {
			errs = append(errs, fmt.Errorf("classicvpn remove stale files: %w", err))
		}
	}

	var removedServices []string
	for svc := range m.services {
		if !services[svc] {
			removedServices = append(removedServices, svc)
		}
	}
	sort.Strings(removedServices)
	reloadSet := make(map[string]bool, len(services))
	for svc := range services {
		reloadSet[svc] = true
	}
	for _, svc := range removedServices {
		if svc == "swanctl" && services["strongswan"] {
			reloadSet["swanctl"] = true
			continue
		}
		if err := m.stopService(svc); err != nil {
			errs = append(errs, err)
		}
	}
	ordered := make([]string, 0, len(reloadSet))
	for svc := range reloadSet {
		ordered = append(ordered, svc)
	}
	sort.Strings(ordered)
	for _, svc := range ordered {
		if err := m.driver.ReloadService(svc); err != nil {
			errs = append(errs, fmt.Errorf("classicvpn reload %s: %w", svc, err))
		}
	}
	if len(errs) > 0 {
		for path := range nextApplied {
			m.applied[path] = true
		}
		for svc := range services {
			m.services[svc] = true
		}
		return errors.Join(errs...)
	}
	m.applied = nextApplied
	m.active = nextActive
	m.services = services
	return nil
}

func (m *Manager) StopAllWithError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ordered := make([]string, 0, len(m.services))
	for svc := range m.services {
		ordered = append(ordered, svc)
	}
	sort.Strings(ordered)
	var errs []error
	failed := make(map[string]bool)
	for _, svc := range ordered {
		if err := m.stopService(svc); err != nil {
			errs = append(errs, err)
			failed[svc] = true
		}
	}
	if len(errs) > 0 {
		m.services = failed
		return errors.Join(errs...)
	}
	m.services = make(map[string]bool)
	m.active = make(map[int64]string)
	return nil
}

func (m *Manager) StopAll() {
	if err := m.StopAllWithError(); err != nil {
		fmt.Fprintf(os.Stderr, "classicvpn stop: %v\n", err)
	}
}

var (
	optionsXL2TPDRe = regexp.MustCompile(`^options\.xl2tpd\.[0-9]+$`)
	openVPNFileRe   = regexp.MustCompile(`^mixgate-[0-9]+(\.conf|\.users|-auth\.sh|-ca\.pem|-cert\.pem|-key\.pem|-ta\.key)$`)
	ikeConfRe       = regexp.MustCompile(`^mixgate-ikev2-[0-9]+\.conf$`)
	ikeCARe         = regexp.MustCompile(`^mixgate-[0-9]+-ca\.pem$`)
	ikeCertRe       = regexp.MustCompile(`^mixgate-[0-9]+-cert\.pem$`)
	ikeKeyRe        = regexp.MustCompile(`^mixgate-[0-9]+-key\.pem$`)
)

func isManagedPath(root, path string, content []byte) bool {
	rel, err := filepath.Rel(filepath.Join(root, "etc"), path)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	switch {
	case len(parts) == 1 && parts[0] == "ipsec.conf":
		return strings.Contains(string(content), "conn l2tp-")
	case len(parts) == 1 && parts[0] == "ipsec.secrets":
		return strings.Contains(string(content), managedMarker)
	case len(parts) == 2 && parts[0] == "xl2tpd" && parts[1] == "xl2tpd.conf":
		return strings.Contains(string(content), "[lns l2tp-")
	case len(parts) == 2 && parts[0] == "ppp" && parts[1] == "chap-secrets":
		return strings.Contains(string(content), managedMarker)
	case len(parts) == 2 && parts[0] == "ppp":
		return optionsXL2TPDRe.MatchString(parts[1])
	case len(parts) == 3 && parts[0] == "openvpn" && parts[1] == "server":
		return openVPNFileRe.MatchString(parts[2])
	case len(parts) == 3 && parts[0] == "swanctl" && parts[1] == "conf.d":
		return ikeConfRe.MatchString(parts[2])
	case len(parts) == 3 && parts[0] == "swanctl" && parts[1] == "x509ca":
		return ikeCARe.MatchString(parts[2])
	case len(parts) == 3 && parts[0] == "swanctl" && parts[1] == "x509":
		return ikeCertRe.MatchString(parts[2])
	case len(parts) == 3 && parts[0] == "swanctl" && parts[1] == "private":
		return ikeKeyRe.MatchString(parts[2])
	default:
		return false
	}
}

func managedCandidateDirs(root string) []string {
	etc := filepath.Join(root, "etc")
	return []string{
		etc,
		filepath.Join(etc, "xl2tpd"),
		filepath.Join(etc, "ppp"),
		filepath.Join(etc, "openvpn", "server"),
		filepath.Join(etc, "swanctl", "conf.d"),
		filepath.Join(etc, "swanctl", "x509ca"),
		filepath.Join(etc, "swanctl", "x509"),
		filepath.Join(etc, "swanctl", "private"),
	}
}

func inboundIDFromService(service string) (int64, bool) {
	const prefix = "openvpn-server@mixgate-"
	if !strings.HasPrefix(service, prefix) {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(service, prefix), 10, 64)
	return id, err == nil && id > 0
}

func ValidateSettings(protocol string, raw []byte) error {
	switch protocol {
	case "l2tp_ipsec":
		var settings L2TPSettings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return fmt.Errorf("invalid l2tp_ipsec settings: %w", err)
		}
		if err := ValidatePreSharedKey(settings.PSK); err != nil {
			return err
		}
		if _, err := parseSubnet(settings.SubnetCIDR, "10.77.0.0/24"); err != nil {
			return err
		}
		if _, err := parseDNS(settings.DNS, "1.1.1.1, 8.8.8.8"); err != nil {
			return err
		}
		_, err := validateMTU(settings.MTU)
		return err
	case "ikev2":
		var settings IKEv2Settings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return fmt.Errorf("invalid ikev2 settings: %w", err)
		}
		serverID, err := validateServerID(settings.ServerID)
		if err != nil {
			return err
		}
		if _, err := parseSubnet(settings.SubnetCIDR, "10.78.0.0/24"); err != nil {
			return err
		}
		if _, err := parseDNS(settings.DNS, "1.1.1.1"); err != nil {
			return err
		}
		if _, err := validateMTU(settings.MTU); err != nil {
			return err
		}
		return validateProvisionedCerts(settings.CAPEM, settings.CertPEM, settings.KeyPEM, serverID, false, true)
	case "openvpn":
		var settings OpenVPNSettings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return fmt.Errorf("invalid openvpn settings: %w", err)
		}
		if _, err := validateTransport(settings.Transport); err != nil {
			return err
		}
		if _, err := validateOpenVPNCipher(settings.Cipher); err != nil {
			return err
		}
		if _, err := validateOpenVPNDigest(settings.AuthDigest); err != nil {
			return err
		}
		if _, err := parseSubnet(settings.SubnetCIDR, "10.79.0.0/24"); err != nil {
			return err
		}
		if _, err := parseDNS(settings.DNS, "1.1.1.1"); err != nil {
			return err
		}
		if _, err := validateMTU(settings.MTU); err != nil {
			return err
		}
		if err := validateTLSCryptKey(settings.TLSCryptKey); err != nil {
			return err
		}
		return validateProvisionedCerts(settings.CAPEM, settings.ServerCertPEM, settings.ServerKeyPEM, "", true, false)
	default:
		return fmt.Errorf("unsupported classic vpn protocol: %s", protocol)
	}
}

func validateProvisionedCerts(caPEM, certPEM, keyPEM, serverName string, requireCA, validateIdentity bool) error {
	caPEM = strings.TrimSpace(caPEM)
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if caPEM == "" && certPEM == "" && keyPEM == "" {
		return nil
	}
	if certPEM == "" || keyPEM == "" || (requireCA && caPEM == "") {
		return fmt.Errorf("incomplete provisioned certificate material")
	}
	return validateCertMaterial(certMaterial{ca: caPEM, cert: certPEM, key: keyPEM}, serverName, requireCA, validateIdentity)
}
