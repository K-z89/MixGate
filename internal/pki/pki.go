package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"mixgate/internal/database"
)

const (
	SettingCACertPEM     = "pki_ca_cert_pem"
	SettingCAKeyPEM      = "pki_ca_key_pem"
	SettingServerCertPEM = "pki_server_cert_pem"
	SettingServerKeyPEM  = "pki_server_key_pem"
	DefaultRSAKeyBits    = 4096
)

type CA struct {
	Cert          *x509.Certificate
	Key           *rsa.PrivateKey
	CertPEM       []byte
	KeyPEM        []byte
	ServerCert    tls.Certificate
	ServerCertPEM []byte
	ServerKeyPEM  []byte
}

func EnsureCA(ctx context.Context, store *database.Store, extraHosts ...string) (*CA, error) {
	return EnsureCAWithBits(ctx, store, DefaultRSAKeyBits, extraHosts...)
}

func EnsureCAWithBits(ctx context.Context, store *database.Store, bits int, extraHosts ...string) (*CA, error) {
	caCertPEM, _, errCert := store.GetSetting(ctx, SettingCACertPEM)
	caKeyPEM, _, errKey := store.GetSetting(ctx, SettingCAKeyPEM)

	var ca *CA
	if errCert == nil && errKey == nil && caCertPEM != "" && caKeyPEM != "" {
		parsed, err := ParseCA([]byte(caCertPEM), []byte(caKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("parse stored CA: %w", err)
		}
		ca = parsed
	} else {
		if errCert != nil && !errors.Is(errCert, database.ErrNotFound) {
			return nil, fmt.Errorf("load CA cert setting: %w", errCert)
		}
		if errKey != nil && !errors.Is(errKey, database.ErrNotFound) {
			return nil, fmt.Errorf("load CA key setting: %w", errKey)
		}
		if (caCertPEM != "") != (caKeyPEM != "") {
			return nil, errors.New("stored CA is incomplete: exactly one of CA cert/key is present; refusing to generate a new root CA")
		}
		generated, err := GenerateCA(bits)
		if err != nil {
			return nil, fmt.Errorf("generate root CA: %w", err)
		}
		if err := store.SetSetting(ctx, SettingCACertPEM, string(generated.CertPEM), false); err != nil {
			return nil, fmt.Errorf("persist CA cert: %w", err)
		}
		if err := store.SetSetting(ctx, SettingCAKeyPEM, string(generated.KeyPEM), true); err != nil {
			return nil, fmt.Errorf("persist CA key: %w", err)
		}
		ca = generated
	}

	srvCertPEM, _, errSC := store.GetSetting(ctx, SettingServerCertPEM)
	srvKeyPEM, _, errSK := store.GetSetting(ctx, SettingServerKeyPEM)
	if errSC == nil && errSK == nil && srvCertPEM != "" && srvKeyPEM != "" {
		srvCertPEM = string(appendChainPEM([]byte(srvCertPEM), ca.CertPEM))
		pair, err := tls.X509KeyPair([]byte(srvCertPEM), []byte(srvKeyPEM))
		if err == nil && len(pair.Certificate) > 0 {
			if leaf, parseErr := x509.ParseCertificate(pair.Certificate[0]); parseErr == nil {
				now := time.Now().UTC()
				if now.After(leaf.NotBefore) && now.AddDate(0, 0, 30).Before(leaf.NotAfter) {
					ca.ServerCert = pair
					ca.ServerCertPEM = []byte(srvCertPEM)
					ca.ServerKeyPEM = []byte(srvKeyPEM)
					return ca, nil
				}
			}
		}
	}

	certPEM, keyPEM, err := ca.IssueServerCert(bits, extraHosts...)
	if err != nil {
		return nil, fmt.Errorf("issue control server cert: %w", err)
	}
	if err := store.SetSetting(ctx, SettingServerCertPEM, string(certPEM), false); err != nil {
		return nil, fmt.Errorf("persist server cert: %w", err)
	}
	if err := store.SetSetting(ctx, SettingServerKeyPEM, string(keyPEM), true); err != nil {
		return nil, fmt.Errorf("persist server key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load issued server keypair: %w", err)
	}
	ca.ServerCert = pair
	ca.ServerCertPEM = certPEM
	ca.ServerKeyPEM = keyPEM
	return ca, nil
}

func GenerateCA(bits int) (*CA, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"MixGate Control Plane"},
			CommonName:   "MixGate Root CA",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid CA private key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("stored CA certificate is not a CA certificate")
	}
	if cert.PublicKeyAlgorithm != x509.RSA {
		return nil, errors.New("stored CA certificate must use RSA")
	}
	if rsaPub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || rsaPub.N.Cmp(key.PublicKey.N) != 0 || rsaPub.E != key.PublicKey.E {
		return nil, errors.New("stored CA key does not match CA certificate")
	}
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

func (c *CA) IssueServerCert(bits int, extraHosts ...string) ([]byte, []byte, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	dnsNames := []string{"localhost", "mixgate-master"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, h := range extraHosts {
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"MixGate Control Plane"},
			CommonName:   "mixgate-master",
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign server cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = appendChainPEM(certPEM, c.CertPEM)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM, nil
}

func appendChainPEM(certPEM, chainPEM []byte) []byte {
	if len(chainPEM) == 0 {
		return certPEM
	}
	chainBlock, _ := pem.Decode(chainPEM)
	if chainBlock == nil {
		return certPEM
	}
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && subtle.ConstantTimeCompare(block.Bytes, chainBlock.Bytes) == 1 {
			return certPEM
		}
	}
	out := make([]byte, 0, len(certPEM)+len(chainPEM)+1)
	out = append(out, certPEM...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, chainPEM...)
	return out
}

func parseCertPEM(certPEM []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate PEM: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate found in PEM")
	}
	return certs, nil
}

func (c *CA) SignAgentCSR(csrPEM []byte, nodeUUID string, ttl time.Duration) ([]byte, string, error) {
	return c.SignAgentCSRWithRole(csrPEM, nodeUUID, "node_mix", ttl)
}

func (c *CA) SignAgentCSRWithRole(csrPEM []byte, nodeUUID, role string, ttl time.Duration) ([]byte, string, error) {
	if nodeUUID == "" {
		return nil, "", errors.New("node UUID is required")
	}
	if role != "mixel" && role != "node_mix" {
		role = "node_mix"
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("invalid CSR signature: %w", err)
	}
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, "", errors.New("CSR RSA key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() && pub.Curve != elliptic.P521() {
			return nil, "", errors.New("CSR ECDSA key must use P-256 or stronger")
		}
	case ed25519.PublicKey:
	default:
		return nil, "", errors.New("unsupported CSR public key type")
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, "", err
	}
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization:       []string{"MixGate Node Agent"},
			OrganizationalUnit: []string{"role=" + role},
			CommonName:         nodeUUID,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(ttl),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{{Scheme: "urn", Opaque: "mixgate:node:" + nodeUUID}},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, csr.PublicKey, c.Key)
	if err != nil {
		return nil, "", fmt.Errorf("sign agent cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return certPEM, hex.EncodeToString(sum[:]), nil
}

func NodeUUIDFromCert(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, uri := range cert.URIs {
		if uri != nil && uri.Scheme == "urn" && strings.HasPrefix(uri.Opaque, "mixgate:node:") {
			return strings.TrimPrefix(uri.Opaque, "mixgate:node:")
		}
	}
	return cert.Subject.CommonName
}

func ValidateAgentCertBinding(cert *x509.Certificate, nodeUUID string) error {
	if cert == nil || nodeUUID == "" {
		return errors.New("missing agent certificate identity")
	}
	if cert.Subject.CommonName != nodeUUID {
		return errors.New("certificate common name does not match node identity")
	}
	for _, uri := range cert.URIs {
		if uri != nil && uri.Scheme == "urn" && strings.HasPrefix(uri.Opaque, "mixgate:node:") {
			if strings.TrimPrefix(uri.Opaque, "mixgate:node:") != nodeUUID {
				return errors.New("certificate SAN does not match node identity")
			}
		}
	}
	return nil
}

func ExtractAgentRole(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		if ou == "role=mixel" {
			return "mixel"
		}
		if ou == "role=node_mix" {
			return "node_mix"
		}
	}
	return "node_mix"
}

func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.CertPEM)
	return pool
}

func (c *CA) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    c.CertPool(),
		Certificates: []tls.Certificate{c.ServerCert},
	}
}

func (c *CA) ControlPlaneTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    c.CertPool(),
		Certificates: []tls.Certificate{c.ServerCert},
	}
}

func ClientTLSConfig(caPEM, certPEM, keyPEM []byte, serverName string) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA PEM bundle")
	}
	if serverName == "" {
		serverName = "mixgate-master"
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{pair},
		ServerName:   serverName,
	}, nil
}

func GenerateClientKeyAndCSR(commonName string, bits int) ([]byte, []byte, error) {
	if bits < 2048 {
		bits = DefaultRSAKeyBits
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate client rsa key: %w", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"MixGate Node Agent"},
			CommonName:   commonName,
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}

func GenerateSelfSignedTunnelCert(sni string) (certPEM string, keyPEM string, fingerprintHex string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", fmt.Errorf("generate tunnel rsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", "", err
	}
	cn := strings.TrimSpace(sni)
	if cn == "" {
		cn = "cdn-edge.cloudflare-dns.com"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", "", fmt.Errorf("create tunnel cert: %w", err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sum := sha256.Sum256(der)
	return string(cPEM), string(kPEM), hex.EncodeToString(sum[:]), nil
}

func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func ValidateEnrollURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return nil, errors.New("master URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse master URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("master URL must include a host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u, nil
	case "http":
		if IsLoopbackHost(host) {
			return u, nil
		}
		return nil, errors.New("insecure http enrollment is forbidden for non-loopback hosts; use verified https")
	default:
		return nil, fmt.Errorf("unsupported master URL scheme %q (must be https)", u.Scheme)
	}
}

var systemCertPool = x509.SystemCertPool

func mergedEnrollRootPool(caPEM []byte) (*x509.CertPool, []*x509.Certificate, error) {
	pool, err := systemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	var anchors []*x509.Certificate
	if len(caPEM) > 0 {
		parsed, parseErr := parseCertPEM(caPEM)
		if parseErr != nil {
			return nil, nil, errors.New("invalid CA certificate PEM")
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, nil, errors.New("invalid CA certificate PEM")
		}
		anchors = parsed
	}
	return pool, anchors, nil
}

func NormalizePinSHA256(pin string) string {
	cleaned := strings.ToLower(strings.TrimSpace(pin))
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func BuildEnrollTLSConfig(caPEM []byte, caPinSHA256 string) (*tls.Config, error) {
	pool, anchors, err := mergedEnrollRootPool(caPEM)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
		RootCAs:            pool,
	}
	pin := NormalizePinSHA256(caPinSHA256)
	if pin == "" {
		return cfg, nil
	}
	pinBytes, err := hex.DecodeString(pin)
	if err != nil || len(pinBytes) != sha256.Size {
		return nil, errors.New("ca_pin must be a 64-character hex SHA-256 fingerprint")
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		return verifyPinnedEnrollPeer(state, pool, anchors, pinBytes)
	}
	return cfg, nil
}

func fingerprintMatches(cert *x509.Certificate, pinBytes []byte) bool {
	if cert == nil {
		return false
	}
	sum := sha256.Sum256(cert.Raw)
	return subtle.ConstantTimeCompare(sum[:], pinBytes) == 1
}

func verifyPinnedEnrollPeer(state tls.ConnectionState, roots *x509.CertPool, anchors []*x509.Certificate, pinBytes []byte) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("peer presented no TLS certificates")
	}
	leaf := state.PeerCertificates[0]
	pinMatchesLeaf := fingerprintMatches(leaf, pinBytes)
	pinMatchesPresented := false
	for _, cert := range state.PeerCertificates {
		if fingerprintMatches(cert, pinBytes) {
			pinMatchesPresented = true
		}
	}
	pinMatchesAnchor := false
	for _, cert := range anchors {
		if fingerprintMatches(cert, pinBytes) {
			pinMatchesAnchor = true
		}
	}
	if !pinMatchesPresented && !pinMatchesAnchor {
		return errors.New("peer certificate does not match pinned SHA-256 fingerprint")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err == nil {
		for _, chain := range chains {
			for _, cert := range chain {
				if fingerprintMatches(cert, pinBytes) {
					return nil
				}
			}
		}
		return errors.New("verified chain does not contain pinned SHA-256 fingerprint")
	}
	if pinMatchesLeaf {
		now := time.Now().UTC()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return errors.New("pinned peer certificate is expired or not yet valid")
		}
		if len(leaf.ExtKeyUsage) > 0 {
			serverAuth := false
			for _, usage := range leaf.ExtKeyUsage {
				if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
					serverAuth = true
				}
			}
			if !serverAuth {
				return errors.New("pinned peer certificate is not valid for server authentication")
			}
		}
		return nil
	}
	return fmt.Errorf("pinned peer certificate chain verification failed: %w", err)
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n, nil
}
