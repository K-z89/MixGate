package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRealityProbeSSRFBlocked(t *testing.T) {
	targets := []string{
		"127.0.0.1:443",
		"10.0.0.5:443",
		"172.16.0.5:443",
		"192.168.1.5:443",
		"169.254.169.254:80",
		"169.254.1.1:443",
		"100.64.0.1:443",
		"0.0.0.0:443",
		"224.0.0.1:443",
		"255.255.255.255:443",
		"[::1]:443",
		"[::]:443",
		"[fe80::1]:443",
		"[fd00::1]:443",
		"[ff02::1]:443",
		"[::ffff:127.0.0.1]:443",
		"localhost:443",
		"foo.localhost:443",
		"2130706433:443",
		"0x7f000001:443",
		"0177.0.0.1:443",
		"user@example.com:443",
		"example.com:0",
		"example.com:65536",
		"example.com:https",
		"example.com:-443",
		"exa mple.com:443",
		"under_score.example.com:443",
	}
	for _, target := range targets {
		res := ProbeRealityTarget(context.Background(), target, ProbeOptions{Timeout: time.Second})
		if res.Reachable {
			t.Fatalf("target %q must not be reachable", target)
		}
		if res.Error == "" {
			t.Fatalf("target %q must report an error", target)
		}
	}
}

func TestRealityProbeDoesNotDialLoopbackListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	res := ProbeRealityTarget(context.Background(), ln.Addr().String(), ProbeOptions{Timeout: time.Second})
	if res.Reachable || !strings.Contains(res.Error, "blocked") {
		t.Fatalf("expected SSRF block, got %+v", res)
	}
	select {
	case <-accepted:
		t.Fatalf("probe dialed the loopback listener")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestStrictDialerControlBlocksResolvedPrivateIP(t *testing.T) {
	dialer := strictProbeDialer(time.Second, false)
	if dialer.Control == nil {
		t.Fatalf("strict dialer must install a Control hook")
	}
	blocked := []string{"127.0.0.1:443", "10.1.2.3:443", "169.254.169.254:80", "[::1]:443", "[fe80::1]:443", "224.0.0.1:443", "0.0.0.0:443"}
	for _, addr := range blocked {
		if err := dialer.Control("tcp", addr, nil); err == nil {
			t.Fatalf("dial-time control must block resolved %s", addr)
		}
	}
	if err := dialer.Control("tcp", "8.8.8.8:443", nil); err != nil {
		t.Fatalf("dial-time control must allow public IP: %v", err)
	}
	if err := dialer.Control("tcp", "not-an-ip:443", nil); err == nil {
		t.Fatalf("dial-time control must reject non-IP dial address")
	}
}

func TestOutboundProbeSSRFBlocked(t *testing.T) {
	cases := []struct {
		protocol string
		endpoint string
	}{
		{"vless", "127.0.0.1:443"},
		{"vless", "10.0.0.5:443"},
		{"vmess", "192.168.1.5:10086"},
		{"vless", "169.254.169.254:80"},
		{"wireguard", "127.0.0.1:51820"},
		{"wireguard", "172.16.0.5:51820"},
		{"warp", "[::1]:2408"},
		{"wireguard", "[fd00::1]:51820"},
		{"vless", "localhost:443"},
		{"vless", "example.com:0"},
		{"vless", "example.com:99999"},
		{"vless", "example.com:https"},
		{"vless", "2130706433:443"},
	}
	for _, tc := range cases {
		res := ProbeOutboundEndpoint(context.Background(), tc.protocol, tc.endpoint, time.Second)
		if res.Reachable {
			t.Fatalf("%s %q must not be reachable", tc.protocol, tc.endpoint)
		}
		if res.Error == "" {
			t.Fatalf("%s %q must report an error", tc.protocol, tc.endpoint)
		}
	}
}

func TestOutboundProbeDoesNotDialLoopbackListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	res := ProbeOutboundEndpoint(context.Background(), "vless", ln.Addr().String(), time.Second)
	if res.Reachable || !strings.Contains(res.Error, "blocked") {
		t.Fatalf("expected SSRF block, got %+v", res)
	}
	select {
	case <-accepted:
		t.Fatalf("probe dialed the loopback listener")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestProbeConcurrencyLimit(t *testing.T) {
	oldLimiter := globalProbeLimiter
	oldDial := dialProbeTCP
	globalProbeLimiter = newProbeLimiter(2, 1000, 1000)
	defer func() {
		globalProbeLimiter = oldLimiter
		dialProbeTCP = oldDial
	}()
	var current atomic.Int32
	var maxSeen atomic.Int32
	release := make(chan struct{})
	dialProbeTCP = func(ctx context.Context, dialer *net.Dialer, network string, address string) (net.Conn, error) {
		now := current.Add(1)
		for {
			peak := maxSeen.Load()
			if now <= peak || maxSeen.CompareAndSwap(peak, now) {
				break
			}
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		current.Add(-1)
		return nil, errors.New("fake dial failure")
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ProbeRealityTarget(context.Background(), "8.8.8.8:443", ProbeOptions{Timeout: 5 * time.Second})
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for current.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if current.Load() != 2 {
		close(release)
		wg.Wait()
		t.Fatalf("expected 2 concurrent probes in flight, got %d", current.Load())
	}
	time.Sleep(100 * time.Millisecond)
	if peak := maxSeen.Load(); peak > 2 {
		t.Fatalf("concurrency limit exceeded: peak %d", peak)
	}
	close(release)
	wg.Wait()
	if peak := maxSeen.Load(); peak != 2 {
		t.Fatalf("expected peak concurrency 2, got %d", peak)
	}
}

func TestProbeRateLimit(t *testing.T) {
	limiter := newProbeLimiter(10, 1, 20)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	release()
	start := time.Now()
	release, err = limiter.acquire(context.Background())
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	release()
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Fatalf("rate limit did not delay second acquire: %v", elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := limiter.acquire(ctx); err == nil {
		t.Fatalf("cancelled acquire must fail")
	}
}

type fakeUDPConn struct {
	readData []byte
	readErr  error
	writeErr error
}

func (c *fakeUDPConn) Read(b []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return copy(b, c.readData), nil
}

func (c *fakeUDPConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(b), nil
}

func (c *fakeUDPConn) Close() error                       { return nil }
func (c *fakeUDPConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *fakeUDPConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *fakeUDPConn) SetDeadline(t time.Time) error      { return nil }
func (c *fakeUDPConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *fakeUDPConn) SetWriteDeadline(t time.Time) error { return nil }

type fakeTimeoutError struct{}

func (fakeTimeoutError) Error() string   { return "i/o timeout" }
func (fakeTimeoutError) Timeout() bool   { return true }
func (fakeTimeoutError) Temporary() bool { return true }

func TestProbeUDPConnAccuracy(t *testing.T) {
	reachable, confirmed, err := probeUDPConn(&fakeUDPConn{readData: []byte{0x02}}, time.Second)
	if !reachable || !confirmed || err != nil {
		t.Fatalf("reply must be reachable+confirmed, got %v %v %v", reachable, confirmed, err)
	}
	refused := fmt.Errorf("read udp: %w", syscall.ECONNREFUSED)
	reachable, confirmed, err = probeUDPConn(&fakeUDPConn{readErr: refused}, time.Second)
	if reachable || confirmed || err == nil {
		t.Fatalf("ICMP unreachable must be unreachable, got %v %v %v", reachable, confirmed, err)
	}
	reachable, confirmed, err = probeUDPConn(&fakeUDPConn{readErr: fakeTimeoutError{}}, time.Second)
	if !reachable || confirmed || err != nil {
		t.Fatalf("silence must be reachable but unconfirmed, got %v %v %v", reachable, confirmed, err)
	}
	reachable, confirmed, err = probeUDPConn(&fakeUDPConn{readErr: os.ErrDeadlineExceeded}, time.Second)
	if !reachable || confirmed || err != nil {
		t.Fatalf("deadline must be reachable but unconfirmed, got %v %v %v", reachable, confirmed, err)
	}
	reachable, _, err = probeUDPConn(&fakeUDPConn{writeErr: errors.New("write failed")}, time.Second)
	if reachable || err == nil {
		t.Fatalf("write failure must be unreachable, got %v %v", reachable, err)
	}
}

func TestParseResolvConf(t *testing.T) {
	data := []byte("# comment\n" +
		"nameserver 1.1.1.1\n" +
		"nameserver 8.8.8.8 # inline comment\n" +
		"; another comment\n" +
		"nameserver [2606:4700:4700::1111]\n" +
		"nameserver 2606:4700:4700::1001 ; trailing\n" +
		"nameserver 1.1.1.1\n" +
		"nameserver not-an-ip\n" +
		"search example.com\n" +
		"options edns0\n" +
		"nameserver 127.0.0.53\n")
	got := ParseResolvConf(data)
	want := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2606:4700:4700::1001", "127.0.0.53"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ParseResolvConf = %v, want %v", got, want)
	}
	usable := usableDNSServers(got)
	if strings.Join(usable, ",") != strings.Join(want[:4], ",") {
		t.Fatalf("usableDNSServers must drop the systemd-resolved stub, got %v", usable)
	}
}

func TestDetectSystemDNSServersStubUpstream(t *testing.T) {
	oldRead := readProbeFile
	defer func() { readProbeFile = oldRead }()
	readProbeFile = func(path string) ([]byte, error) {
		switch path {
		case "/etc/resolv.conf":
			return []byte("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), nil
		case "/run/systemd/resolve/resolv.conf":
			return []byte("nameserver 192.168.1.1\nnameserver 1.1.1.1\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}
	got := detectSystemDNSServers()
	if strings.Join(got, ",") != "192.168.1.1,1.1.1.1" {
		t.Fatalf("detectSystemDNSServers = %v", got)
	}
	readProbeFile = func(path string) ([]byte, error) {
		if path == "/etc/resolv.conf" {
			return []byte("nameserver 127.0.0.53\n"), nil
		}
		return nil, os.ErrNotExist
	}
	if got := detectSystemDNSServers(); len(got) != 0 {
		t.Fatalf("stub-only detection must return none for public fallback, got %v", got)
	}
}

func TestNormalizeDNSServerEntry(t *testing.T) {
	valid := map[string]string{
		"1.1.1.1":                   "1.1.1.1",
		"1.1.1.1:53":                "1.1.1.1",
		"[2606:4700:4700::1111]":    "2606:4700:4700::1111",
		"[2606:4700:4700::1111]:53": "2606:4700:4700::1111",
		"2606:4700:4700::1111":      "2606:4700:4700::1111",
		"192.168.1.1":               "192.168.1.1",
		"fd00::1":                   "fd00::1",
		" 8.8.8.8 # comment":        "8.8.8.8",
		"::ffff:8.8.8.8":            "8.8.8.8",
	}
	for raw, want := range valid {
		got, err := normalizeDNSServerEntry(raw)
		if err != nil || got != want {
			t.Fatalf("normalizeDNSServerEntry(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	invalid := []string{"", "localhost", "dns.example.com", "127.0.0.53", "127.0.0.1", "[::1]", "169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0", "1.1.1.1:5353", "1.1.1.1:https"}
	for _, raw := range invalid {
		if got, err := normalizeDNSServerEntry(raw); err == nil {
			t.Fatalf("normalizeDNSServerEntry(%q) = %q, want error", raw, got)
		}
	}
}

func TestProbeNetworkRejectsInvalidDNSServers(t *testing.T) {
	res := ProbeNetwork(context.Background(), NetworkProbeRequest{
		DNSServers: []string{"127.0.0.53", "localhost", "1.1.1.1:5353", "[::1]:53"},
		TimeoutMs:  100,
	})
	if len(res.DNSResults) != 4 {
		t.Fatalf("expected 4 dns results, got %+v", res.DNSResults)
	}
	for _, dns := range res.DNSResults {
		if dns.Reachable {
			t.Fatalf("invalid dns server %q must not be reachable", dns.Server)
		}
	}
}

func TestProbeNetworkPeerSSRFBlocked(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "localhost", "::1", "224.0.0.1"} {
		res := ProbeNetwork(context.Background(), NetworkProbeRequest{
			PeerHost:   host,
			PeerPort:   443,
			DNSServers: []string{"127.0.0.53"},
			TimeoutMs:  100,
		})
		if res.PeerReach {
			t.Fatalf("peer host %q must not be reachable", host)
		}
	}
}
