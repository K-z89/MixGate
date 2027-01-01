package external

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRatholeV050URLsAndSHA256Table(t *testing.T) {
	failAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failAPI.Close()

	opts := &InstallOptions{
		HTTPClient:       failAPI.Client(),
		GitHubAPIBaseURL: failAPI.URL,
	}

	cases := []struct {
		goarch  string
		wantURL string
	}{
		{"amd64", "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-x86_64-unknown-linux-gnu.zip"},
		{"arm64", "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-aarch64-unknown-linux-musl.zip"},
		{"arm", "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-armv7-unknown-linux-musleabihf.zip"},
	}

	for _, tc := range cases {
		gotURL, archType, err := BuildEngineDownloadURL(context.Background(), "rathole", "v0.5.0", tc.goarch, opts)
		if err != nil {
			t.Fatalf("BuildEngineDownloadURL(%s): %v", tc.goarch, err)
		}
		if archType != "zip" || gotURL != tc.wantURL {
			t.Fatalf("BuildEngineDownloadURL(%s) = (%q, %q), want (%q, zip)", tc.goarch, gotURL, archType, tc.wantURL)
		}
		sha := RatholeExpectedSHA256(gotURL, tc.goarch)
		if len(sha) != 64 {
			t.Fatalf("expected 64-hex SHA-256 for %s, got %q", tc.goarch, sha)
		}
	}
}

func TestRatholeRelay502FallbackAndSHA256Verify(t *testing.T) {
	zipPayload := buildMockZip(t, "rathole", []byte("\x7fELF\necho rathole 0.5.0\n"))
	sum := sha256.Sum256(zipPayload)
	validSHA := hex.EncodeToString(sum[:])

	var relayHits atomic.Int32
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer relaySrv.Close()

	var directHits atomic.Int32
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		if strings.HasSuffix(r.URL.Path, "rathole-x86_64-unknown-linux-gnu.zip") {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipPayload)
			return
		}
		http.NotFound(w, r)
	}))
	defer directSrv.Close()

	enginesDir := filepath.Join(t.TempDir(), "engines")
	info, err := InstallEngine(context.Background(), enginesDir, "rathole", "v0.5.0", &InstallOptions{
		GOARCH:            "amd64",
		MasterArtifactURL: relaySrv.URL + "/agent/artifacts/rathole/v0.5.0/amd64",
		MasterHTTPClient:  relaySrv.Client(),
		HTTPClient:        directSrv.Client(),
		AllowTestBaseURL:  directSrv.URL,
		ExpectedSHA256:    validSHA,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("expected clean fallback from 502 relay to direct download: %v", err)
	}
	if !info.Installed {
		t.Fatalf("expected rathole to be installed")
	}
	if relayHits.Load() == 0 || directHits.Load() == 0 {
		t.Fatalf("expected both relay (%d) and direct fallback (%d) to be attempted", relayHits.Load(), directHits.Load())
	}
	if _, err := os.Stat(filepath.Join(enginesDir, "rathole")); err != nil {
		t.Fatalf("expected rathole binary at %s: %v", enginesDir, err)
	}

	badDir := filepath.Join(t.TempDir(), "engines-bad")
	badSHA := strings.Repeat("0", 64)
	if _, err := InstallEngine(context.Background(), badDir, "rathole", "v0.5.0", &InstallOptions{
		GOARCH:            "amd64",
		MasterArtifactURL: relaySrv.URL + "/agent/artifacts/rathole/v0.5.0/amd64",
		MasterHTTPClient:  relaySrv.Client(),
		HTTPClient:        directSrv.Client(),
		AllowTestBaseURL:  directSrv.URL,
		ExpectedSHA256:    badSHA,
		RetryBaseDelay:    5 * time.Millisecond,
	}); err == nil {
		t.Fatalf("expected SHA-256 mismatch to reject installation")
	}
	if _, err := os.Stat(filepath.Join(badDir, "rathole")); !os.IsNotExist(err) {
		t.Fatalf("tampered rathole binary must not be installed on SHA-256 mismatch")
	}
}
