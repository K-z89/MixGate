package tlsmgr

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTempACMEChallengeServerLifecycle(t *testing.T) {
	webroot := t.TempDir()
	srv, boundAddr, err := StartTempACMEChallengeServer("127.0.0.1:0", webroot)
	if err != nil {
		t.Fatalf("StartTempACMEChallengeServer failed: %v", err)
	}

	token := "v080-challenge-token"
	expected := "v080-challenge-token.thumbprint123"
	tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	if err := writeFileAtomic(tokenPath, []byte(expected), 0o644); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	if !verifyLocalACMEChallenge(context.Background(), boundAddr, "panel.example.com", token, expected) {
		t.Fatalf("expected verifyLocalACMEChallenge to succeed on %s", boundAddr)
	}

	resp, err := http.Get("http://" + boundAddr + "/not-acme")
	if err != nil {
		t.Fatalf("get non-acme path: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for non-acme path, got %d", resp.StatusCode)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("shutdown temp acme server: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if isTCPAddrListening(boundAddr) {
		t.Fatalf("expected temp acme server on %s to be shut down", boundAddr)
	}
}

func TestHTTPSRedirectListenerPlainHTTPAndTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	redirectLn := NewHTTPSRedirectListener(rawLn, tlsCfg, RedirectConfig{
		CanonicalHost: "panel.example.com",
		AllowedHosts:  []string{"panel.example.com"},
	})

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("tls-ok"))
		}),
	}
	go func() {
		_ = srv.Serve(redirectLn)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	addr := rawLn.Addr().String()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial plain http: %v", err)
	}
	_, _ = conn.Write([]byte("GET /mg-secret/login HTTP/1.1\r\nHost: panel.example.com:2053\r\n\r\n"))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read redirect status: %v", err)
	}
	if !strings.Contains(statusLine, "308 Permanent Redirect") {
		t.Fatalf("expected 308 Permanent Redirect, got %q", statusLine)
	}
	locHeader := ""
	for {
		line, lErr := br.ReadString('\n')
		if strings.TrimSpace(line) == "" || lErr != nil {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "location:") {
			locHeader = strings.TrimSpace(line[len("location:"):])
		}
	}
	_ = conn.Close()
	expectedLoc := "https://panel.example.com:" + strings.Split(addr, ":")[1] + "/mg-secret/login"
	if locHeader != expectedLoc {
		t.Fatalf("unexpected Location header: got %q want %q", locHeader, expectedLoc)
	}

	httpsClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := httpsClient.Get("https://" + addr + "/health")
	if err != nil {
		t.Fatalf("https request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("expected 200 tls-ok, got %d %q", resp.StatusCode, string(body))
	}

	_ = os.RemoveAll(t.TempDir())
}

func TestRedirectListener_RejectsUntrustedHostAndProtocolRelativePath(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		DNSNames:     []string{"panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	redirectLn := NewHTTPSRedirectListener(rawLn, tlsCfg, RedirectConfig{
		CanonicalHost: "panel.example.com",
		AllowedHosts:  []string{"panel.example.com", "sub.example.com"},
	})
	defer redirectLn.Close()

	addr := rawLn.Addr().String()
	port := strings.Split(addr, ":")[1]

	sendRaw := func(rawReq string) (string, string) {
		t.Helper()
		conn, dErr := net.DialTimeout("tcp", addr, 2*time.Second)
		if dErr != nil {
			t.Fatalf("dial: %v", dErr)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(rawReq))
		br := bufio.NewReader(conn)
		statusLine, rErr := br.ReadString('\n')
		if rErr != nil {
			return "", ""
		}
		loc := ""
		for {
			line, lErr := br.ReadString('\n')
			if strings.TrimSpace(line) == "" || lErr != nil {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "location:") {
				loc = strings.TrimSpace(line[len("location:"):])
			}
		}
		return strings.TrimSpace(statusLine), loc
	}

	for _, tc := range []struct {
		name string
		req  string
	}{
		{
			name: "evil host",
			req:  "GET /login HTTP/1.1\r\nHost: evil.com\r\n\r\n",
		},
		{
			name: "evil host with port",
			req:  "GET /login HTTP/1.1\r\nHost: evil.com:2053\r\n\r\n",
		},
		{
			name: "userinfo host injection",
			req:  "GET /login HTTP/1.1\r\nHost: panel.example.com@evil.com\r\n\r\n",
		},
		{
			name: "protocol relative path",
			req:  "GET //evil.com HTTP/1.1\r\nHost: panel.example.com\r\n\r\n",
		},
		{
			name: "backslash protocol relative path",
			req:  "GET /\\evil.com HTTP/1.1\r\nHost: panel.example.com\r\n\r\n",
		},
		{
			name: "missing host header",
			req:  "GET /login HTTP/1.1\r\n\r\n",
		},
		{
			name: "duplicate host headers",
			req:  "GET /login HTTP/1.1\r\nHost: panel.example.com\r\nHost: evil.com\r\n\r\n",
		},
	} {
		status, loc := sendRaw(tc.req)
		if strings.Contains(status, "308") || loc != "" {
			t.Fatalf("%s: expected rejection without redirect, got status=%q location=%q", tc.name, status, loc)
		}
	}

	status, loc := sendRaw("GET /mg-secret/login HTTP/1.1\r\nHost: sub.example.com:9999\r\n\r\n")
	if !strings.Contains(status, "308 Permanent Redirect") {
		t.Fatalf("expected 308 for valid allowlisted host, got %q", status)
	}
	wantLoc := "https://panel.example.com:" + port + "/mg-secret/login"
	if loc != wantLoc {
		t.Fatalf("expected canonical Location %q, got %q", wantLoc, loc)
	}
}
