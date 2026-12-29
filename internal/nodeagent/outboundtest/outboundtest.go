package outboundtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"mixgate/internal/agenthub"
	"mixgate/internal/netprobe"
	"mixgate/internal/nodeagent/xray"
)

const DefaultExitURL = "https://ipapi.co/json/"

type Tester struct {
	BinaryPath     string
	ExitURL        string
	commandFactory func(ctx context.Context, name string, args ...string) *exec.Cmd
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

func errorResult(msg string) netprobe.OutboundProbeResult {
	return netprobe.OutboundProbeResult{
		Status:    "error",
		Reachable: false,
		Error:     msg,
	}
}

func BuildProbeConfig(ob agenthub.SyncOutbound, socksPort int) (map[string]any, error) {
	probeOb := ob
	probeOb.Enabled = true
	entry, ok := xray.BuildOutboundEntry(probeOb)
	if !ok {
		return nil, fmt.Errorf("unsupported or invalid %s outbound settings", strings.TrimSpace(ob.Protocol))
	}
	tag, _ := entry["tag"].(string)
	if tag == "" {
		tag = xray.OutboundTag(ob.OutboundID)
		entry["tag"] = tag
	}
	return map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []map[string]any{
			{
				"tag":      "probe-in",
				"listen":   "127.0.0.1",
				"port":     socksPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
				},
			},
		},
		"outbounds": []map[string]any{
			entry,
			{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{},
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{
					"type":        "field",
					"inboundTag":  []string{"probe-in"},
					"outboundTag": tag,
				},
			},
		},
	}, nil
}

func ParseExitResponse(raw []byte) (string, string, error) {
	var parsed struct {
		IP          string `json:"ip"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Error       any    `json:"error"`
		Reason      string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", "", fmt.Errorf("decode exit IP response: %w", err)
	}
	ip := strings.TrimSpace(parsed.IP)
	if ip == "" || net.ParseIP(ip) == nil {
		if parsed.Reason != "" {
			return "", "", errors.New("exit IP lookup failed: " + parsed.Reason)
		}
		return "", "", errors.New("exit IP lookup returned no valid IP")
	}
	country := strings.ToUpper(strings.TrimSpace(parsed.CountryCode))
	if country == "" && len(strings.TrimSpace(parsed.Country)) == 2 {
		country = strings.ToUpper(strings.TrimSpace(parsed.Country))
	}
	return ip, country, nil
}

func (t Tester) Probe(ctx context.Context, ob agenthub.SyncOutbound, timeout time.Duration) netprobe.OutboundProbeResult {
	protocol := strings.ToLower(strings.TrimSpace(ob.Protocol))
	if protocol == "blackhole" {
		return errorResult("blackhole outbound drops all traffic; no exit IP")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	binaryPath := strings.TrimSpace(t.BinaryPath)
	if binaryPath == "" {
		return errorResult("xray binary not available on node; cannot run outbound exit test")
	}
	if _, err := os.Stat(binaryPath); err != nil {
		if resolved, lookErr := exec.LookPath(binaryPath); lookErr == nil {
			binaryPath = resolved
		} else {
			return errorResult("xray binary not available on node; cannot run outbound exit test")
		}
	}

	socksPort, err := freeTCPPort()
	if err != nil {
		return errorResult("allocate probe port: " + err.Error())
	}
	cfg, err := BuildProbeConfig(ob, socksPort)
	if err != nil {
		return errorResult(err.Error())
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		return errorResult("encode probe config: " + err.Error())
	}
	tmpDir, err := os.MkdirTemp("", "mixgate-outbound-test-*")
	if err != nil {
		return errorResult("create probe directory: " + err.Error())
	}
	defer os.RemoveAll(tmpDir)
	configPath := filepath.Join(tmpDir, "xray.json")
	if err := os.WriteFile(configPath, rawCfg, 0o600); err != nil {
		return errorResult("write probe config: " + err.Error())
	}

	factory := t.commandFactory
	if factory == nil {
		factory = exec.CommandContext
	}
	cmd := factory(probeCtx, binaryPath, xray.BuildRunArgs(configPath)...)
	stderr := &boundedBuffer{max: 4096}
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return errorResult("start temporary xray for outbound test: " + err.Error())
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	if err := waitForTCP(probeCtx, socksAddr, done, stderr); err != nil {
		return errorResult(err.Error())
	}
	exitURL := strings.TrimSpace(t.ExitURL)
	if exitURL == "" {
		exitURL = DefaultExitURL
	}
	return fetchExitIP(probeCtx, socksAddr, exitURL)
}

func freeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func waitForTCP(ctx context.Context, addr string, done chan error, stderr *boundedBuffer) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			done <- err
			msg := "temporary xray exited before probe port was ready"
			if err != nil {
				msg += ": " + err.Error()
			}
			if tail := stderr.String(); tail != "" {
				msg += ": " + tail
			}
			return errors.New(msg)
		case <-ctx.Done():
			return errors.New("outbound exit test timed out waiting for temporary xray")
		default:
		}
		conn, err := (&net.Dialer{Timeout: 250 * time.Millisecond}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("temporary xray probe port did not start listening")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func fetchExitIP(ctx context.Context, socksAddr, exitURL string) netprobe.OutboundProbeResult {
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return errorResult("create socks dialer: " + err.Error())
	}
	transport := &http.Transport{
		Proxy:               nil,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
		transport.DialContext = contextDialer.DialContext
	} else {
		transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return errors.New("exit IP lookup redirect refused")
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, exitURL, nil)
	if err != nil {
		return errorResult("create exit IP request: " + err.Error())
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "MixGate outbound test")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errorResult("outbound exit test timed out")
		}
		return errorResult("exit IP request through outbound failed: " + err.Error())
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	latency := int(time.Since(start).Milliseconds())
	if latency < 1 {
		latency = 1
	}
	if err != nil {
		return errorResult("read exit IP response: " + err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errorResult(fmt.Sprintf("exit IP lookup returned HTTP %d", resp.StatusCode))
	}
	exitIP, countryCode, err := ParseExitResponse(body)
	if err != nil {
		return errorResult(err.Error())
	}
	return netprobe.OutboundProbeResult{
		Status:      "ok",
		LatencyMs:   latency,
		ExitIP:      exitIP,
		CountryCode: countryCode,
		Reachable:   true,
		Confirmed:   true,
		PingMs:      latency,
	}
}
