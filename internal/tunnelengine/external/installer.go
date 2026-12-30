package external

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

const (
	DefaultEnginesDir     = "/usr/local/lib/mixgate/engines"
	DefaultGOSTVersion    = "3.2.6"
	DefaultRatholeVersion = "0.5.0"
	DefaultUDP2RawVersion = "20261129.0"
	UDP2RawAssetName      = "udp2raw_binaries.tar.gz"
	UDP2RawRepo           = "wangyu-/udp2raw"
)

var (
	installLocks   sync.Map
	versionTokenRe = regexp.MustCompile(`(?i)v?([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?)`)
	trustedHosts   = map[string]bool{
		"github.com":                           true,
		"api.github.com":                       true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
	}
	RatholeV050SHA256 = map[string]string{
		"rathole-x86_64-unknown-linux-gnu.zip":       "3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e",
		"rathole-aarch64-unknown-linux-musl.zip":     "fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564",
		"rathole-armv7-unknown-linux-musleabihf.zip": "e8662d80d2cc9acc5f8f4d8a1c1a5ff7717b2fa71919a405d0eed8b64c8c1d88",
	}
)

type InstallOptions struct {
	EnginesDir        string
	HTTPClient        *http.Client
	MasterArtifactURL string
	MasterHTTPClient  *http.Client
	GOARCH            string
	AllowTestBaseURL  string
	GitHubAPIBaseURL  string
	ExpectedSHA256    string
	StreamTimeout     time.Duration
	StallTimeout      time.Duration
	RetryBaseDelay    time.Duration
	Force             bool
}

func ResolveEnginesDir(preferred string) string {
	if strings.TrimSpace(preferred) != "" {
		return strings.TrimSpace(preferred)
	}
	return DefaultEnginesDir
}

func EngineBinaryPath(enginesDir, engine string) string {
	dir := ResolveEnginesDir(enginesDir)
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "backhaul":
		return filepath.Join(dir, "backhaul")
	case "rathole":
		return filepath.Join(dir, "rathole")
	case "gost":
		return filepath.Join(dir, "gost")
	case "udp2raw":
		return filepath.Join(dir, "udp2raw")
	default:
		return ""
	}
}

func EngineArchiveType(engine string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "backhaul", "gost", "udp2raw":
		return "tar.gz", nil
	case "rathole":
		return "zip", nil
	default:
		return "", fmt.Errorf("unsupported external tunnel engine: %s", engine)
	}
}

func ValidateTrustedURL(rawURL string, allowTestBase string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid download url: %w", err)
	}
	if allowTestBase != "" && strings.HasPrefix(rawURL, allowTestBase) {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("untrusted url scheme %q (must be https)", u.Scheme)
	}
	if !trustedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("untrusted download host %q", u.Hostname())
	}
	return nil
}

func BackhaulAssetName(goarch string) (string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for backhaul: %s", goarch)
	}
	return fmt.Sprintf("backhaul_linux_%s.tar.gz", arch), nil
}

func RatholeAssetName(goarch string) (string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for rathole: %s", goarch)
	}
	switch arch {
	case "amd64":
		return "rathole-x86_64-unknown-linux-gnu.zip", nil
	case "arm64":
		return "rathole-aarch64-unknown-linux-musl.zip", nil
	case "armv7":
		return "rathole-armv7-unknown-linux-musleabihf.zip", nil
	default:
		return "", fmt.Errorf("unsupported architecture for rathole: %s", goarch)
	}
}

func RatholeExpectedSHA256(dlURL, goarch string) string {
	if !strings.Contains(dlURL, "/v"+DefaultRatholeVersion+"/") {
		return ""
	}
	asset, err := RatholeAssetName(goarch)
	if err != nil {
		return ""
	}
	return RatholeV050SHA256[asset]
}

func NormalizeUDP2RawVersion(raw string) string {
	ver := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if ver == "" || strings.EqualFold(ver, "latest") {
		return DefaultUDP2RawVersion
	}
	return ver
}

func UDP2RawBinaryCandidates(goarch string) ([]string, error) {
	arch, err := selfupdate.MapArch(goarch)
	if err != nil {
		return nil, fmt.Errorf("unsupported architecture for udp2raw: %s", goarch)
	}
	switch arch {
	case "amd64":
		return []string{"udp2raw_amd64", "udp2raw_amd64_hw_aes"}, nil
	case "arm64":
		return []string{"udp2raw_arm64", "udp2raw_arm64_hw_aes", "udp2raw_arm"}, nil
	case "armv7":
		return []string{"udp2raw_arm", "udp2raw_arm_asm_aes"}, nil
	default:
		return nil, fmt.Errorf("unsupported architecture for udp2raw: %s", goarch)
	}
}

func GOSTAssetName(ver, goarch string) (string, error) {
	cleanVer := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if cleanVer == "" || strings.EqualFold(cleanVer, "latest") {
		cleanVer = DefaultGOSTVersion
	}
	archTag, err := selfupdate.MapArch(goarch)
	if err != nil {
		return "", fmt.Errorf("unsupported architecture for gost: %s", goarch)
	}
	return fmt.Sprintf("gost_%s_linux_%s.tar.gz", cleanVer, archTag), nil
}

func BuildEngineDownloadURL(ctx context.Context, engine, targetVer, goarch string, opts *InstallOptions) (string, string, error) {
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	eng := strings.ToLower(strings.TrimSpace(engine))
	baseTest := ""
	apiBase := "https://api.github.com"
	var client *http.Client
	if opts != nil {
		baseTest = strings.TrimRight(strings.TrimSpace(opts.AllowTestBaseURL), "/")
		if strings.TrimSpace(opts.GitHubAPIBaseURL) != "" {
			apiBase = strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBaseURL), "/")
		}
		client = opts.HTTPClient
	}
	if client == nil {
		client = selfupdate.NewStreamingHTTPClient(nil)
	}
	mappedArch, archErr := selfupdate.MapArch(goarch)
	if archErr != nil {
		return "", "", fmt.Errorf("unsupported architecture for %s: %s", eng, goarch)
	}

	switch eng {
	case "backhaul":
		asset, err := BackhaulAssetName(goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "tar.gz", nil
		}
		if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "Musixal/Backhaul", targetVer, "backhaul", mappedArch); rErr == nil && resolvedURL != "" {
			return resolvedURL, resolvedArchType, nil
		}
		if targetVer != "" && !strings.EqualFold(targetVer, "latest") {
			tag := ensureVPrefix(targetVer)
			return fmt.Sprintf("https://github.com/Musixal/Backhaul/releases/download/%s/%s", tag, asset), "tar.gz", nil
		}
		return "https://github.com/Musixal/Backhaul/releases/latest/download/" + asset, "tar.gz", nil

	case "rathole":
		asset, err := RatholeAssetName(goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "zip", nil
		}
		if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "rathole-org/rathole", targetVer, "rathole", mappedArch); rErr == nil && resolvedURL != "" {
			return resolvedURL, resolvedArchType, nil
		}
		tag := ensureVPrefix(targetVer)
		if tag == "" || strings.EqualFold(targetVer, "latest") {
			tag = "v" + DefaultRatholeVersion
		}
		return fmt.Sprintf("https://github.com/rathole-org/rathole/releases/download/%s/%s", tag, asset), "zip", nil

	case "gost":
		if baseTest == "" {
			if resolvedURL, resolvedArchType, rErr := ResolveGitHubReleaseAsset(ctx, client, apiBase, "go-gost/gost", targetVer, "gost", mappedArch); rErr == nil && resolvedURL != "" {
				return resolvedURL, resolvedArchType, nil
			}
		}
		ver := strings.TrimSpace(targetVer)
		if ver == "" || strings.EqualFold(ver, "latest") {
			if baseTest == "" {
				if resolved, rErr := resolveLatestGitHubTag(ctx, client, apiBase, "go-gost/gost"); rErr == nil && resolved != "" {
					ver = resolved
				}
			}
			if ver == "" || strings.EqualFold(ver, "latest") {
				ver = "v" + DefaultGOSTVersion
			}
		}
		tag := ensureVPrefix(ver)
		asset, err := GOSTAssetName(tag, goarch)
		if err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + asset, "tar.gz", nil
		}
		return fmt.Sprintf("https://github.com/go-gost/gost/releases/download/%s/%s", tag, asset), "tar.gz", nil

	case "udp2raw":
		if _, err := UDP2RawBinaryCandidates(goarch); err != nil {
			return "", "", err
		}
		if baseTest != "" {
			return baseTest + "/" + UDP2RawAssetName, "tar.gz", nil
		}
		tag := NormalizeUDP2RawVersion(targetVer)
		return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", UDP2RawRepo, tag, UDP2RawAssetName), "tar.gz", nil

	default:
		return "", "", fmt.Errorf("unsupported external tunnel engine: %s", engine)
	}
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

func ResolveGitHubReleaseAssetDigest(ctx context.Context, client *http.Client, apiBase, repo, tag, assetName string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/tags/" + tag
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github api status %d resolving %s %s digest", resp.StatusCode, repo, tag)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(raw) == 0 {
		return "", errors.New("empty github release response")
	}
	var payload struct {
		Assets []githubReleaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	for _, asset := range payload.Assets {
		if asset.Name != assetName {
			continue
		}
		digest := strings.TrimSpace(asset.Digest)
		sha := strings.TrimPrefix(digest, "sha256:")
		if sha == digest || sha == "" {
			return "", fmt.Errorf("github release asset %s has no sha256 digest; refusing unverified udp2raw install", assetName)
		}
		clean, vErr := selfupdate.ValidateSHA256(sha)
		if vErr != nil {
			return "", fmt.Errorf("github release asset %s digest is invalid; refusing unverified udp2raw install", assetName)
		}
		return clean, nil
	}
	return "", fmt.Errorf("github release %s %s has no asset %s; refusing unverified udp2raw install", repo, tag, assetName)
}

func ResolveGitHubReleaseAsset(ctx context.Context, client *http.Client, apiBase, repo, targetVer, engine, mappedArch string) (string, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/latest"
	if v := strings.TrimSpace(targetVer); v != "" && !strings.EqualFold(v, "latest") {
		endpoint = strings.TrimRight(apiBase, "/") + "/repos/" + repo + "/releases/tags/" + ensureVPrefix(v)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("github api status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(raw) == 0 {
		return "", "", errors.New("empty github release response")
	}
	var payload struct {
		TagName string               `json:"tag_name"`
		Assets  []githubReleaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", err
	}
	return MatchReleaseAsset(payload.Assets, engine, mappedArch)
}

func MatchReleaseAsset(assets []githubReleaseAsset, engine, mappedArch string) (string, string, error) {
	var archTokens []string
	switch mappedArch {
	case "amd64":
		archTokens = []string{"amd64", "x86_64"}
	case "arm64":
		archTokens = []string{"arm64", "aarch64"}
	case "armv7":
		archTokens = []string{"armv7", "arm32"}
	default:
		return "", "", fmt.Errorf("unsupported arch %s", mappedArch)
	}

	bestURL := ""
	bestType := ""
	bestScore := -1

	for _, a := range assets {
		name := strings.ToLower(strings.TrimSpace(a.Name))
		dlURL := strings.TrimSpace(a.BrowserDownloadURL)
		if name == "" || dlURL == "" {
			continue
		}
		if !strings.Contains(name, "linux") {
			continue
		}
		if strings.Contains(name, "windows") || strings.Contains(name, "darwin") || strings.Contains(name, "freebsd") ||
			strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sig") || strings.HasSuffix(name, ".asc") ||
			strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") || strings.Contains(name, "android") {
			continue
		}

		archType := ""
		if strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") {
			archType = "tar.gz"
		} else if strings.HasSuffix(name, ".zip") {
			archType = "zip"
		} else {
			continue
		}

		matchedArch := false
		for _, tok := range archTokens {
			if strings.Contains(name, tok) {
				matchedArch = true
				break
			}
		}
		if !matchedArch {
			continue
		}

		score := 10
		if strings.Contains(name, strings.ToLower(engine)) {
			score += 5
		}
		if engine == "rathole" {
			if mappedArch == "amd64" && strings.Contains(name, "gnu") {
				score += 4
			} else if strings.Contains(name, "musl") {
				score += 3
			}
		} else {
			if strings.Contains(name, "musl") {
				score += 2
			}
		}
		if score > bestScore {
			bestScore = score
			bestURL = dlURL
			bestType = archType
		}
	}
	if bestURL == "" {
		return "", "", fmt.Errorf("no matching linux %s release asset found for %s", mappedArch, engine)
	}
	return bestURL, bestType, nil
}

func resolveLatestGitHubTag(ctx context.Context, client *http.Client, apiBase, repo string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(apiBase, "/")+"/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "MixGate/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github api status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil || len(raw) == 0 {
		return "", errors.New("empty github response")
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.TagName), nil
}

func ensureVPrefix(v string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "v") {
		return "v" + trimmed
	}
	return trimmed
}

func DetectInstalledEngines(enginesDir string) map[string]models.TunnelEngineInfo {
	out := map[string]models.TunnelEngineInfo{
		"native": {
			Installed: true,
			Version:   version.Version,
			Path:      "built-in",
		},
	}
	for _, eng := range []string{"backhaul", "rathole", "gost", "udp2raw"} {
		p := EngineBinaryPath(enginesDir, eng)
		info := models.TunnelEngineInfo{
			Installed: false,
			Path:      p,
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 && st.Mode()&0o111 != 0 {
			info.Installed = true
			info.Version = detectBinaryVersion(p, eng)
		}
		out[eng] = info
	}
	return out
}

func detectBinaryVersion(binPath, engine string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var args []string
	switch engine {
	case "backhaul":
		args = []string{"-v"}
	case "rathole":
		args = []string{"--version"}
	case "gost":
		args = []string{"-V"}
	case "udp2raw":
		args = []string{"-h"}
	default:
		args = []string{"--version"}
	}
	out, err := exec.CommandContext(ctx, binPath, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "installed"
	}
	if engine == "udp2raw" {
		for _, field := range strings.Fields(string(out)) {
			if strings.HasPrefix(field, "version:") && len(field) > len("version:") {
				return "git-" + strings.TrimPrefix(field, "version:")
			}
		}
		return DefaultUDP2RawVersion
	}
	if m := versionTokenRe.FindStringSubmatch(string(out)); len(m) >= 2 {
		return "v" + m[1]
	}
	return "installed"
}

func EnsureEngineBinary(ctx context.Context, enginesDir, engine string, opts *InstallOptions) (string, error) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	if eng == "" || eng == "native" {
		return "", nil
	}
	targetPath := EngineBinaryPath(enginesDir, eng)
	if targetPath == "" {
		return "", fmt.Errorf("unknown tunnel engine %q", engine)
	}
	force := opts != nil && opts.Force
	if !force {
		if st, err := os.Stat(targetPath); err == nil && !st.IsDir() && st.Size() > 0 && st.Mode()&0o111 != 0 {
			return targetPath, nil
		}
	}
	info, err := InstallEngine(ctx, enginesDir, eng, "latest", opts)
	if err != nil {
		return "", err
	}
	return info.Path, nil
}

func installLockFor(dir, engine string) *sync.Mutex {
	key := filepath.Clean(dir) + "|" + strings.ToLower(strings.TrimSpace(engine))
	lock, _ := installLocks.LoadOrStore(key, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

func InstallEngine(ctx context.Context, enginesDir, engine, targetVer string, opts *InstallOptions) (models.TunnelEngineInfo, error) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	lock := installLockFor(ResolveEnginesDir(enginesDir), eng)
	lock.Lock()
	defer lock.Unlock()
	if opts == nil || !opts.Force {
		if targetPath := EngineBinaryPath(enginesDir, eng); targetPath != "" {
			if st, err := os.Stat(targetPath); err == nil && !st.IsDir() && st.Size() > 0 && st.Mode()&0o111 != 0 {
				return models.TunnelEngineInfo{Installed: true, Version: detectBinaryVersion(targetPath, eng), Path: targetPath}, nil
			}
		}
	}
	if eng == "native" {
		return models.TunnelEngineInfo{Installed: true, Version: version.Version, Path: "built-in"}, nil
	}
	dir := ResolveEnginesDir(enginesDir)
	targetPath := EngineBinaryPath(dir, eng)
	if targetPath == "" {
		return models.TunnelEngineInfo{}, fmt.Errorf("unsupported engine %q", engine)
	}
	archiveType, err := EngineArchiveType(eng)
	if err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	goarch := runtime.GOARCH
	allowTest := ""
	masterURL := ""
	var client *http.Client
	var masterClient *http.Client
	var streamTimeout, stallTimeout, retryDelay time.Duration
	if opts != nil {
		if opts.GOARCH != "" {
			goarch = opts.GOARCH
		}
		allowTest = strings.TrimRight(strings.TrimSpace(opts.AllowTestBaseURL), "/")
		masterURL = strings.TrimSpace(opts.MasterArtifactURL)
		client = opts.HTTPClient
		masterClient = opts.MasterHTTPClient
		streamTimeout = opts.StreamTimeout
		stallTimeout = opts.StallTimeout
		retryDelay = opts.RetryBaseDelay
	}
	if client == nil {
		client = selfupdate.NewStreamingHTTPClient(nil)
	}
	if client.CheckRedirect == nil {
		clone := *client
		clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return ValidateTrustedURL(req.URL.String(), allowTest)
		}
		client = &clone
	}

	var dlRes *selfupdate.DownloadResult
	var masterErr error
	if masterURL != "" {
		mc := masterClient
		if mc == nil {
			mc = client
		}
		dlRes, masterErr = selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
			URL:            masterURL,
			Client:         mc,
			TempPattern:    "mixgate-eng-*." + archiveType,
			MaxBytes:       128 << 20,
			UserAgent:      "MixGate/" + version.Version,
			StreamTimeout:  streamTimeout,
			StallTimeout:   stallTimeout,
			MaxRetries:     selfupdate.DefaultRetryAttempts,
			RetryBaseDelay: retryDelay,
		})
		if dlRes != nil {
			if hdrSHA := strings.TrimSpace(dlRes.Headers.Get("X-Artifact-SHA256")); hdrSHA != "" {
				if cleanSHA, vErr := selfupdate.ValidateSHA256(hdrSHA); vErr == nil && dlRes.SHA256Hex != cleanSHA {
					gotSHA := dlRes.SHA256Hex
					_ = os.Remove(dlRes.TempPath)
					dlRes = nil
					masterErr = fmt.Errorf("master relay sha256 mismatch: expected %s got %s", cleanSHA, gotSHA)
				}
			}
		}
		if dlRes != nil && opts != nil && strings.TrimSpace(opts.ExpectedSHA256) != "" {
			if cleanSHA, vErr := selfupdate.ValidateSHA256(opts.ExpectedSHA256); vErr == nil && dlRes.SHA256Hex != cleanSHA {
				gotSHA := dlRes.SHA256Hex
				_ = os.Remove(dlRes.TempPath)
				dlRes = nil
				masterErr = fmt.Errorf("master relay sha256 mismatch: expected %s got %s", cleanSHA, gotSHA)
			}
		}
	}

	if dlRes == nil {
		dlURL, resolvedType, urlErr := BuildEngineDownloadURL(ctx, eng, targetVer, goarch, opts)
		if urlErr != nil {
			return models.TunnelEngineInfo{Path: targetPath, Error: urlErr.Error()}, urlErr
		}
		archiveType = resolvedType
		if err := ValidateTrustedURL(dlURL, allowTest); err != nil {
			return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
		}
		expectedSHA := ""
		if opts != nil && strings.TrimSpace(opts.ExpectedSHA256) != "" {
			expectedSHA = strings.TrimSpace(opts.ExpectedSHA256)
		} else if eng == "rathole" && allowTest == "" {
			expectedSHA = RatholeExpectedSHA256(dlURL, goarch)
		} else if eng == "udp2raw" && allowTest == "" {
			apiBase := "https://api.github.com"
			if opts != nil && strings.TrimSpace(opts.GitHubAPIBaseURL) != "" {
				apiBase = strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBaseURL), "/")
			}
			digest, dErr := ResolveGitHubReleaseAssetDigest(ctx, client, apiBase, UDP2RawRepo, NormalizeUDP2RawVersion(targetVer), UDP2RawAssetName)
			if dErr != nil {
				return models.TunnelEngineInfo{Path: targetPath, Error: dErr.Error()}, dErr
			}
			expectedSHA = digest
		}
		var directErr error
		dlRes, directErr = selfupdate.DownloadToTempFileWithRetry(ctx, selfupdate.DownloadOptions{
			URL:            dlURL,
			Client:         client,
			TempPattern:    "mixgate-eng-*." + archiveType,
			MaxBytes:       128 << 20,
			ExpectedSHA256: expectedSHA,
			UserAgent:      "MixGate/" + version.Version,
			StreamTimeout:  streamTimeout,
			StallTimeout:   stallTimeout,
			MaxRetries:     selfupdate.DefaultRetryAttempts,
			RetryBaseDelay: retryDelay,
		})
		if directErr != nil {
			if masterErr != nil {
				combined := fmt.Errorf("download %s: master relay failed (%v); direct failed: %w", eng, masterErr, directErr)
				return models.TunnelEngineInfo{Path: targetPath, Error: combined.Error()}, combined
			}
			wrapped := fmt.Errorf("download %s: %w", eng, directErr)
			return models.TunnelEngineInfo{Path: targetPath, Error: wrapped.Error()}, wrapped
		}
	}

	tmpArchivePath := dlRes.TempPath
	defer os.Remove(tmpArchivePath)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	switch archiveType {
	case "tar.gz":
		if eng == "udp2raw" {
			var candidates []string
			candidates, err = UDP2RawBinaryCandidates(goarch)
			if err == nil {
				err = extractBinaryFromTarGzCandidates(tmpArchivePath, candidates, targetPath)
			}
		} else {
			err = extractBinaryFromTarGz(tmpArchivePath, eng, targetPath)
		}
	case "zip":
		err = extractBinaryFromZip(tmpArchivePath, eng, targetPath)
	default:
		err = fmt.Errorf("unsupported archive type: %s", archiveType)
	}
	if err != nil {
		return models.TunnelEngineInfo{Path: targetPath, Error: err.Error()}, err
	}

	ver := detectBinaryVersion(targetPath, eng)
	return models.TunnelEngineInfo{
		Installed: true,
		Version:   ver,
		Path:      targetPath,
	}, nil
}

func extractBinaryFromTarGz(archivePath, binaryName, dstPath string) error {
	return extractBinaryFromTarGzCandidates(archivePath, []string{binaryName, binaryName + ".exe"}, dstPath)
}

func extractBinaryFromTarGzCandidates(archivePath string, candidates []string, dstPath string) error {
	for _, candidate := range candidates {
		found, err := extractNamedBinaryFromTarGz(archivePath, candidate, dstPath)
		if err != nil {
			return err
		}
		if found {
			return nil
		}
	}
	return fmt.Errorf("binary %q not found inside tar.gz archive", strings.Join(candidates, "|"))
}

func extractNamedBinaryFromTarGz(archivePath, binaryName, dstPath string) (bool, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return false, err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return false, fmt.Errorf("open gzip: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) == binaryName {
			return true, writeAtomicExecutable(tr, dstPath)
		}
	}
}
func extractBinaryFromZip(archivePath, binaryName, dstPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		if base == binaryName || base == binaryName+".exe" {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			wErr := writeAtomicExecutable(rc, dstPath)
			_ = rc.Close()
			return wErr
		}
	}
	return fmt.Errorf("binary %q not found inside zip archive", binaryName)
}

func writeAtomicExecutable(r io.Reader, dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(dstPath), filepath.Base(dstPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := out.Name()
	defer os.Remove(tmpPath)
	written, err := io.Copy(out, io.LimitReader(r, (128<<20)+1))
	if err != nil {
		_ = out.Close()
		return err
	}
	if written == 0 {
		_ = out.Close()
		return fmt.Errorf("extracted binary %q is empty", filepath.Base(dstPath))
	}
	if written > 128<<20 {
		_ = out.Close()
		return fmt.Errorf("extracted binary %q exceeds size limit", filepath.Base(dstPath))
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		_ = out.Close()
		return err
	}
	var magic [4]byte
	if _, err := io.ReadFull(out, magic[:]); err != nil || magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F' {
		_ = out.Close()
		return fmt.Errorf("extracted binary %q is not a Linux ELF executable", filepath.Base(dstPath))
	}
	if err := out.Chmod(0o755); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, dstPath)
}
