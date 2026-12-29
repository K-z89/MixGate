package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestEnrollServedOnControlListenerWithoutClientCert(t *testing.T) {
	ca := bootstrapTestCA(t)
	srv := &Server{ca: ca}
	hub := agenthub.NewHub(nil, ca)
	hub.SetEnrollHandler(srv.EnrollHandler())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- hub.StartWithListener(ln)
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hub.Shutdown(ctx)
		<-serveErr
	}()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("append CA PEM")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
		},
	}
	base := "https://" + ln.Addr().String()
	resp, err := client.Get(base + "/api/version")
	if err != nil {
		t.Fatalf("enroll version over control listener: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/version without client cert, got %d", resp.StatusCode)
	}
	if len(resp.TLS.PeerCertificates) != 2 {
		t.Fatalf("expected fullchain of 2 certificates, got %d", len(resp.TLS.PeerCertificates))
	}
	resp, err = client.Get(base + "/agent/version")
	if err != nil {
		t.Fatalf("agent version over control listener: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from /agent/version without client cert, got %d", resp.StatusCode)
	}
}
