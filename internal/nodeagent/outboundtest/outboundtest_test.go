package outboundtest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestBuildProbeConfigRoutesSocksInboundToOutbound(t *testing.T) {
	cfg, err := BuildProbeConfig(agenthub.SyncOutbound{
		OutboundID: 42,
		Protocol:   "socks",
		Settings:   json.RawMessage(`{"address":"proxy.example.com","port":1080,"username":"u","password":"p"}`),
	}, 18080)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{`"tag":"probe-in"`, `"listen":"127.0.0.1"`, `"port":18080`, `"outboundTag":"out_42"`, `"protocol":"freedom"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("probe config missing %s: %s", want, text)
		}
	}
}

func TestParseExitResponse(t *testing.T) {
	ip, country, err := ParseExitResponse([]byte(`{"ip":"203.0.113.9","country_code":"nl"}`))
	if err != nil {
		t.Fatal(err)
	}
	if ip != "203.0.113.9" || country != "NL" {
		t.Fatalf("parsed %q %q", ip, country)
	}
	if _, _, err := ParseExitResponse([]byte(`{"error":true,"reason":"rate limited"}`)); err == nil {
		t.Fatal("expected error for missing ip")
	}
}

func TestProbeBlackholeAndMissingBinary(t *testing.T) {
	blackhole := Tester{BinaryPath: "/nonexistent/xray"}.Probe(context.Background(), agenthub.SyncOutbound{
		OutboundID: 1,
		Protocol:   "blackhole",
		Settings:   json.RawMessage(`{}`),
	}, time.Second)
	if blackhole.Status != "error" || blackhole.Reachable || !strings.Contains(blackhole.Error, "blackhole") {
		t.Fatalf("blackhole result = %+v", blackhole)
	}
	missing := Tester{BinaryPath: "/nonexistent/xray"}.Probe(context.Background(), agenthub.SyncOutbound{
		OutboundID: 2,
		Protocol:   "freedom",
		Settings:   json.RawMessage(`{}`),
	}, time.Second)
	if missing.Status != "error" || missing.ExitIP != "" || !strings.Contains(missing.Error, "xray binary not available") {
		t.Fatalf("missing binary result = %+v", missing)
	}
}

func startSocksStub(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocksConn(conn)
		}
	}()
	return ln.Addr().String()
}

func handleSocksConn(conn net.Conn) {
	defer conn.Close()
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		host = string(name)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portRaw := make([]byte, 2)
	if _, err := io.ReadFull(conn, portRaw); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portRaw)
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, target)
		done <- struct{}{}
	}()
	<-done
}

func TestFetchExitIPThroughSocksStub(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"198.51.100.23","country_code":"DE"}`))
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := fetchExitIP(ctx, startSocksStub(t), server.URL)
	if res.Status != "ok" || !res.Reachable || res.ExitIP != "198.51.100.23" || res.CountryCode != "DE" || res.LatencyMs < 1 {
		t.Fatalf("fetch result = %+v", res)
	}
}
