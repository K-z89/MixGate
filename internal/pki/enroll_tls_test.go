package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

type enrollTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func makeEnrollTestCA(t *testing.T, cn string) enrollTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	return enrollTestCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func makeEnrollTestLeaf(t *testing.T, issuer enrollTestCA, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + 1),
		Subject:      pkix.Name{CommonName: "enroll-test-leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, &key.PublicKey, issuer.key)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("leaf key der: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, issuer.pem...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("leaf pair: %v", err)
	}
	return pair, leaf
}

func enrollHandshake(t *testing.T, serverCert tls.Certificate, clientCfg *tls.Config) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		if tlsConn, ok := conn.(*tls.Conn); ok {
			_ = tlsConn.Handshake()
		}
	}()
	cfg := clientCfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = "127.0.0.1"
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Handshake()
}

func stubSystemPool(t *testing.T, ca enrollTestCA) {
	t.Helper()
	original := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(ca.cert)
		return pool, nil
	}
	t.Cleanup(func() { systemCertPool = original })
}

func TestEnrollTLSMergedSystemAndInternalPools(t *testing.T) {
	publicCA := makeEnrollTestCA(t, "public-test-ca")
	internalCA := makeEnrollTestCA(t, "internal-test-ca")
	otherCA := makeEnrollTestCA(t, "other-test-ca")
	stubSystemPool(t, publicCA)

	publicLeaf, _ := makeEnrollTestLeaf(t, publicCA, nil, []net.IP{net.ParseIP("127.0.0.1")})
	internalLeaf, _ := makeEnrollTestLeaf(t, internalCA, nil, []net.IP{net.ParseIP("127.0.0.1")})
	otherLeaf, _ := makeEnrollTestLeaf(t, otherCA, nil, []net.IP{net.ParseIP("127.0.0.1")})

	cfg, err := BuildEnrollTLSConfig(internalCA.pem, "")
	if err != nil {
		t.Fatalf("BuildEnrollTLSConfig: %v", err)
	}
	if err := enrollHandshake(t, publicLeaf, cfg); err != nil {
		t.Fatalf("system-CA-signed server must verify when internal CA is also passed: %v", err)
	}
	if err := enrollHandshake(t, internalLeaf, cfg); err != nil {
		t.Fatalf("internal-CA-signed server must verify: %v", err)
	}
	if err := enrollHandshake(t, otherLeaf, cfg); err == nil {
		t.Fatal("untrusted-CA-signed server must not verify")
	}
}

func TestEnrollTLSPinnedSelfSignedAndCA(t *testing.T) {
	publicCA := makeEnrollTestCA(t, "public-test-ca")
	internalCA := makeEnrollTestCA(t, "internal-test-ca")
	stubSystemPool(t, publicCA)

	internalLeaf, internalLeafCert := makeEnrollTestLeaf(t, internalCA, []string{"other.example"}, nil)
	publicLeaf, _ := makeEnrollTestLeaf(t, publicCA, nil, []net.IP{net.ParseIP("127.0.0.1")})

	cfg, err := BuildEnrollTLSConfig(internalCA.pem, CertFingerprint(internalCA.cert))
	if err != nil {
		t.Fatalf("BuildEnrollTLSConfig ca pin: %v", err)
	}
	if err := enrollHandshake(t, internalLeaf, cfg); err != nil {
		t.Fatalf("pinned internal CA chain must verify despite IP SAN mismatch: %v", err)
	}
	if err := enrollHandshake(t, publicLeaf, cfg); err == nil {
		t.Fatal("system-trusted server outside the pinned CA must not verify")
	}

	cfg, err = BuildEnrollTLSConfig(nil, CertFingerprint(publicCA.cert))
	if err != nil {
		t.Fatalf("BuildEnrollTLSConfig public pin: %v", err)
	}
	if err := enrollHandshake(t, internalLeaf, cfg); err == nil {
		t.Fatal("internal server must not verify against a public CA pin")
	}

	cfg, err = BuildEnrollTLSConfig(nil, CertFingerprint(internalLeafCert))
	if err != nil {
		t.Fatalf("BuildEnrollTLSConfig leaf pin: %v", err)
	}
	if err := enrollHandshake(t, internalLeaf, cfg); err != nil {
		t.Fatalf("exact leaf pin must verify self-signed-style chain: %v", err)
	}

	cfg, err = BuildEnrollTLSConfig(internalCA.pem, CertFingerprint(publicCA.cert))
	if err != nil {
		t.Fatalf("BuildEnrollTLSConfig mismatch pin: %v", err)
	}
	if err := enrollHandshake(t, internalLeaf, cfg); err == nil {
		t.Fatal("mismatched pin must not verify")
	}

	if _, err := BuildEnrollTLSConfig(nil, "not-a-fingerprint"); err == nil {
		t.Fatal("invalid pin must be rejected")
	}
	if _, err := BuildEnrollTLSConfig([]byte("not pem"), ""); err == nil {
		t.Fatal("invalid CA PEM must be rejected")
	}
}

func TestServerCertFullchainAndControlPlaneTLSConfig(t *testing.T) {
	ca, err := GenerateCA(2048)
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
	if len(pair.Certificate) != 2 {
		t.Fatalf("server cert must serve fullchain leaf+CA, got %d certificates", len(pair.Certificate))
	}
	ca.ServerCert = pair
	ca.ServerCertPEM = certPEM
	ca.ServerKeyPEM = keyPEM

	if ca.ServerTLSConfig().ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("ServerTLSConfig must keep RequireAndVerifyClientCert")
	}
	controlCfg := ca.ControlPlaneTLSConfig()
	if controlCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatal("ControlPlaneTLSConfig must verify a client cert when given")
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", controlCfg)
	if err != nil {
		t.Fatalf("control listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tlsConn, ok := c.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
			}(conn)
		}
	}()

	enrollCfg, err := BuildEnrollTLSConfig(ca.CertPEM, CertFingerprint(ca.Cert))
	if err != nil {
		t.Fatalf("enroll cfg: %v", err)
	}
	enrollCfg.ServerName = "127.0.0.1"
	conn, err := tls.Dial("tcp", ln.Addr().String(), enrollCfg)
	if err != nil {
		t.Fatalf("unenrolled client must reach control TLS for enrollment: %v", err)
	}
	if got := len(conn.ConnectionState().PeerCertificates); got != 2 {
		t.Fatalf("control server must present fullchain, got %d peer certificates", got)
	}
	_ = conn.Close()

	otherCA, err := GenerateCA(2048)
	if err != nil {
		t.Fatalf("other CA: %v", err)
	}
	badKeyPEM, csrPEM, err := GenerateClientKeyAndCSR("bad-node", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	badCertPEM, _, err := otherCA.SignAgentCSR(csrPEM, "bad-node", time.Hour)
	if err != nil {
		t.Fatalf("sign bad cert: %v", err)
	}
	badPair, err := tls.X509KeyPair(badCertPEM, badKeyPEM)
	if err != nil {
		t.Fatalf("bad pair: %v", err)
	}
	badCfg := enrollCfg.Clone()
	badCfg.Certificates = []tls.Certificate{badPair}
	badConn, err := tls.Dial("tcp", ln.Addr().String(), badCfg)
	if err == nil {
		_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = badConn.Write([]byte("x"))
		buf := make([]byte, 1)
		_, readErr := badConn.Read(buf)
		_ = badConn.Close()
		if readErr == nil {
			t.Fatal("client cert from a foreign CA must be rejected on the control plane")
		}
	}
}
