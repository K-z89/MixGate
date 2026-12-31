package classicvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return serial.Add(serial, big.NewInt(1)), nil
}

func generateServerCerts(serverName string) (string, string, string, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return "", "", "", err
	}
	now := time.Now().Add(-time.Hour)
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "MixGate Classic VPN CA"},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serverSerial, err := randomSerial()
	if err != nil {
		return "", "", "", err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:          serverSerial,
		Subject:               pkix.Name{CommonName: serverName},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(serverName); ip != nil {
		serverTemplate.IPAddresses = []net.IP{ip}
	} else {
		serverTemplate.DNSNames = []string{serverName}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		return "", "", "", err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if caPEM == nil || certPEM == nil || keyPEM == nil {
		return "", "", "", fmt.Errorf("encode generated certificate material")
	}
	return string(caPEM), string(certPEM), string(keyPEM), nil
}

func parseCertificatePEM(value string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(value)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate PEM block")
	}
	return certs, nil
}

func certificateCurrentlyUsable(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && cert.NotAfter.After(now.AddDate(0, 0, 30))
}

func validateCertMaterial(material certMaterial, serverName string, requireCA bool, validateIdentity bool) error {
	pair, err := tls.X509KeyPair([]byte(material.cert), []byte(material.key))
	if err != nil {
		return fmt.Errorf("invalid server certificate/key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return fmt.Errorf("server certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	now := time.Now()
	if !certificateCurrentlyUsable(leaf, now) {
		return fmt.Errorf("server certificate is expired, not yet valid, or within 30 days of expiry")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) == 0 {
		return fmt.Errorf("server certificate key usage does not permit TLS server authentication")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				allowed = true
			}
		}
		if !allowed {
			return fmt.Errorf("server certificate extended key usage does not permit server authentication")
		}
	}
	if validateIdentity {
		if err := leaf.VerifyHostname(serverName); err != nil {
			return fmt.Errorf("server certificate does not match identity %q: %w", serverName, err)
		}
	}
	if material.ca == "" {
		if requireCA {
			return fmt.Errorf("CA certificate is required")
		}
		return nil
	}
	caCerts, err := parseCertificatePEM(material.ca)
	if err != nil {
		return fmt.Errorf("invalid CA certificate: %w", err)
	}
	for _, ca := range caCerts {
		if !ca.IsCA || !certificateCurrentlyUsable(ca, now) {
			continue
		}
		if err := leaf.CheckSignatureFrom(ca); err == nil {
			return nil
		}
	}
	return fmt.Errorf("server certificate is not signed by a currently valid CA in the supplied CA material")
}
