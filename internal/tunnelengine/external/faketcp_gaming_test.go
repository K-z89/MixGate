package external

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestGenerateUDP2RawConfIranAndForeign(t *testing.T) {
	base := agenthub.SyncTunnelItem{
		TunnelID:      7,
		Engine:        "udp2raw",
		Mode:          "faketcp",
		ListenPort:    51821,
		TargetPort:    51820,
		TransportPort: 4096,
		PeerHost:      "198.51.100.55",
		MTU:           1280,
		PSK:           "abcdef0123456789",
	}
	iran := base
	iran.Role = "iran"
	conf, err := GenerateUDP2RawConf(iran, iran.ListenPort, iran.TargetPort)
	if err != nil {
		t.Fatalf("iran conf: %v", err)
	}
	for _, want := range []string{"-c\n", "-l 0.0.0.0:51821\n", "-r 198.51.100.55:4096\n", "-k abcdef0123456789\n", "--raw-mode faketcp\n", "--cipher-mode aes128cbc\n", "--auth-mode hmac_sha1\n", "-a\n", "--keep-rule\n", "--mtu-warn 1280\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("iran conf missing %q:\n%s", want, conf)
		}
	}
	foreign := base
	foreign.Role = "foreign"
	conf, err = GenerateUDP2RawConf(foreign, foreign.ListenPort, foreign.TargetPort)
	if err != nil {
		t.Fatalf("foreign conf: %v", err)
	}
	for _, want := range []string{"-s\n", "-l 0.0.0.0:4096\n", "-r 127.0.0.1:51820\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("foreign conf missing %q:\n%s", want, conf)
		}
	}
	bad := base
	bad.Role = "iran"
	bad.PSK = "has space"
	if _, err := GenerateUDP2RawConf(bad, bad.ListenPort, bad.TargetPort); err == nil {
		t.Fatalf("expected whitespace PSK rejection")
	}
	bad.PSK = ""
	if _, err := GenerateUDP2RawConf(bad, bad.ListenPort, bad.TargetPort); err == nil {
		t.Fatalf("expected empty PSK rejection")
	}
}

func TestClassifyUDP2RawErrorActionable(t *testing.T) {
	cases := map[string]string{
		"socket: Operation not permitted": "CAP_NET_RAW",
		"iptables: No chain/target/match": "install iptables",
		"bind: Address already in use":    "already in use",
		"sendto: Network is unreachable":  "firewall allows inbound TCP",
		"some unrelated log line":         "some unrelated log line",
	}
	for in, want := range cases {
		if got := ClassifyUDP2RawError(in); !strings.Contains(got, want) {
			t.Fatalf("ClassifyUDP2RawError(%q) = %q, want substring %q", in, got, want)
		}
	}
}

func TestUDP2RawInstallerPinningAndDigest(t *testing.T) {
	if DefaultUDP2RawVersion != agenthub.DefaultUDP2RawVersion {
		t.Fatalf("pinned udp2raw version drift: external %s agenthub %s", DefaultUDP2RawVersion, agenthub.DefaultUDP2RawVersion)
	}
	if got := NormalizeUDP2RawVersion("latest"); got != DefaultUDP2RawVersion {
		t.Fatalf("latest must pin to %s, got %s", DefaultUDP2RawVersion, got)
	}
	if got := NormalizeUDP2RawVersion("v20261129.0"); got != "20261129.0" {
		t.Fatalf("v prefix must be stripped, got %s", got)
	}
	dlURL, archType, err := BuildEngineDownloadURL(context.Background(), "udp2raw", "latest", "arm64", nil)
	if err != nil {
		t.Fatalf("build url: %v", err)
	}
	wantURL := "https://github.com/wangyu-/udp2raw/releases/download/" + DefaultUDP2RawVersion + "/udp2raw_binaries.tar.gz"
	if dlURL != wantURL || archType != "tar.gz" {
		t.Fatalf("unexpected url %s type %s", dlURL, archType)
	}
	candidates, err := UDP2RawBinaryCandidates("arm64")
	if err != nil || len(candidates) == 0 || candidates[0] != "udp2raw_arm64" {
		t.Fatalf("arm64 candidates: %v %v", candidates, err)
	}

	sum := sha256.Sum256([]byte("payload"))
	sumHex := hex.EncodeToString(sum[:])
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/repos/wangyu-/udp2raw/releases/tags/"+DefaultUDP2RawVersion) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"assets":[{"name":"udp2raw_binaries.tar.gz","browser_download_url":"https://github.com/x","digest":"sha256:%s"}]}`, sumHex)
	}))
	defer api.Close()
	digest, err := ResolveGitHubReleaseAssetDigest(context.Background(), api.Client(), api.URL, UDP2RawRepo, DefaultUDP2RawVersion, UDP2RawAssetName)
	if err != nil || digest != sumHex {
		t.Fatalf("digest resolve: %s %v", digest, err)
	}

	noDigest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"assets":[{"name":"udp2raw_binaries.tar.gz","browser_download_url":"https://github.com/x"}]}`)
	}))
	defer noDigest.Close()
	if _, err := ResolveGitHubReleaseAssetDigest(context.Background(), noDigest.Client(), noDigest.URL, UDP2RawRepo, DefaultUDP2RawVersion, UDP2RawAssetName); err == nil {
		t.Fatalf("expected fail-closed error when GitHub digest is missing")
	}
}

func buildMultiTarGz(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, data := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestInstallUDP2RawExtractsPreferredArchBinary(t *testing.T) {
	payload := buildMultiTarGz(t, map[string][]byte{
		"udp2raw_amd64_hw_aes": []byte("#!/bin/sh\necho hw-aes\n"),
		"udp2raw_amd64":        []byte("#!/bin/sh\necho udp2raw plain\n"),
		"udp2raw_arm":          []byte("#!/bin/sh\necho arm\n"),
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/"+UDP2RawAssetName) {
			_, _ = w.Write(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	engDir := t.TempDir()
	info, err := InstallEngine(context.Background(), engDir, "udp2raw", "latest", &InstallOptions{
		EnginesDir:       engDir,
		HTTPClient:       ts.Client(),
		GOARCH:           "amd64",
		AllowTestBaseURL: ts.URL,
		Force:            true,
	})
	if err != nil || !info.Installed {
		t.Fatalf("install udp2raw: %+v %v", info, err)
	}
	raw, err := os.ReadFile(filepath.Join(engDir, "udp2raw"))
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if !strings.Contains(string(raw), "udp2raw plain") {
		t.Fatalf("expected plain amd64 binary preferred over hw_aes, got %q", string(raw))
	}
	if !DetectInstalledEngines(engDir)["udp2raw"].Installed {
		t.Fatalf("udp2raw not detected as installed")
	}
}

func TestDedupWindowDuplicatesOutOfOrderAndWrap(t *testing.T) {
	var d DedupWindow
	if !d.Accept(100) || d.Accept(100) {
		t.Fatalf("duplicate seq must be dropped")
	}
	if !d.Accept(102) || !d.Accept(101) || d.Accept(101) || d.Accept(102) {
		t.Fatalf("out-of-order within window must be accepted once")
	}
	if !d.Accept(100 + dedupWindowBit + 10) {
		t.Fatalf("seq beyond window must be accepted and slide")
	}
	if d.Accept(100) {
		t.Fatalf("ancient seq must be dropped")
	}
	var w DedupWindow
	if !w.Accept(0xFFFFFFFE) || !w.Accept(0xFFFFFFFF) || !w.Accept(0) || w.Accept(0) || !w.Accept(1) {
		t.Fatalf("sequence wrap handling broken")
	}
	if NormalizeDupFactor(false, 3) != 1 || NormalizeDupFactor(true, 0) != 2 || NormalizeDupFactor(true, 3) != 3 {
		t.Fatalf("dup factor normalization broken")
	}
}

func TestFrameDedupTTL(t *testing.T) {
	f := NewFrameDedup(500*time.Millisecond, 16)
	key := sha256.Sum256([]byte("frame"))
	now := time.Now()
	if !f.Accept(key, now) || f.Accept(key, now.Add(10*time.Millisecond)) {
		t.Fatalf("identical frame inside TTL must be dropped")
	}
	if !f.Accept(key, now.Add(600*time.Millisecond)) {
		t.Fatalf("identical frame after TTL must be accepted")
	}
}

func TestDupShimPairDeduplicatesBothDirections(t *testing.T) {
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoConn.Close()
	var echoCount atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rErr := echoConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			echoCount.Add(1)
			_, _ = echoConn.WriteToUDP(buf[:n], from)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	foreignShim, err := StartDupShim(ctx, "127.0.0.1:0", echoConn.LocalAddr().(*net.UDPAddr), 3, false)
	if err != nil {
		t.Fatalf("foreign shim: %v", err)
	}
	defer foreignShim.Stop()
	iranShim, err := StartDupShim(ctx, "127.0.0.1:0", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: foreignShim.EntryPort()}, 3, true)
	if err != nil {
		t.Fatalf("iran shim: %v", err)
	}
	defer iranShim.Stop()

	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: iranShim.EntryPort()})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	const packets = 20
	for i := 0; i < packets; i++ {
		if _, err := client.Write([]byte(fmt.Sprintf("game-%02d", i))); err != nil {
			t.Fatalf("client write: %v", err)
		}
	}
	received := make(map[string]bool)
	buf := make([]byte, 2048)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	for len(received) < packets {
		n, rErr := client.Read(buf)
		if rErr != nil {
			t.Fatalf("client read after %d replies: %v", len(received), rErr)
		}
		received[string(buf[:n])] = true
	}
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, rErr := client.Read(buf); rErr == nil {
		t.Fatalf("expected no duplicate replies, got extra %q", string(buf[:n]))
	}
	if got := echoCount.Load(); got != packets {
		t.Fatalf("echo target must receive each packet once despite x3 duplication, got %d want %d", got, packets)
	}
	if foreignShim.DroppedDuplicates() == 0 || iranShim.DroppedDuplicates() == 0 {
		t.Fatalf("expected dropped duplicates on both shims, foreign=%d iran=%d", foreignShim.DroppedDuplicates(), iranShim.DroppedDuplicates())
	}
}
